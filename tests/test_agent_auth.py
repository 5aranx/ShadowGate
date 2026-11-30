from __future__ import annotations

import sqlite3
import threading
from typing import Any

import httpx
import pytest
from conftest import AGENT_HEADER, fetchall, sha256_hex

from shadowgate.agent.executor import Executor
from shadowgate.agent.poll import AgentAuthError, Poller
from shadowgate.plugins.base import Registry
from shadowgate.plugins.loader import load_builtins
from shadowgate.server.app import create_app
from shadowgate.server.store import Store

RUNBOOK = {
    "name": "demo",
    "max_concurrent": 2,
    "steps": [
        {"name": "inventory", "action": "system_info", "targets": {"tag": "linux"}},
        {
            "name": "disk",
            "action": "disk_health",
            "targets": {"tag": "linux"},
            "depends_on": ["inventory"],
        },
        {
            "name": "compensate-disk",
            "action": "disk_health",
            "targets": {"tag": "linux"},
            "compensate_for": "disk",
        },
    ],
}


def _ah(token: str) -> dict[str, str]:
    return {AGENT_HEADER: token}


def _audit_entries(client: Any) -> list[dict[str, Any]]:
    resp = client.get("/audit", headers={"Authorization": "Bearer tok-view"})
    return resp.json()["entries"]


def _audit_events(client: Any) -> list[str]:
    return [e["event"] for e in _audit_entries(client)]


def test_t2a_enroll_returns_agent_token_once(rbac_client, admin_h, mint):
    token = mint(rbac_client, admin_h)
    resp = rbac_client.post(
        "/enroll", json={"agent_id": "a1", "token": token, "tags": "linux"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "enrolled"
    assert body["agent_id"] == "a1"
    assert body["agent_token"]
    assert resp.headers.get("Cache-Control") == "no-store"

    entry = next(e for e in _audit_entries(rbac_client) if e["event"] == "agent_enrolled")
    assert entry["detail"]["tags"] == "linux"
    assert entry["detail"]["reclaimed"] is False
    assert entry["detail"]["bound"] is False


def test_t2b_only_hash_stored_and_no_plaintext(rbac_client, admin_h, mint, tmp_path):
    token = mint(rbac_client, admin_h)
    agent_token = rbac_client.post(
        "/enroll", json={"agent_id": "a1", "token": token}
    ).json()["agent_token"]

    rows = fetchall(tmp_path / "sg.db", "SELECT secret_hash FROM agents WHERE id='a1'")
    assert rows and rows[0][0] == sha256_hex(agent_token)

    conn = sqlite3.connect(str(tmp_path / "sg.db"))
    conn.execute("PRAGMA wal_checkpoint(FULL)")
    conn.close()
    blob = b""
    for name in ("sg.db", "sg.db-wal", "sg.db-shm"):
        candidate = tmp_path / name
        if candidate.exists():
            blob += candidate.read_bytes()
    assert agent_token.encode() not in blob
    assert agent_token not in (tmp_path / "audit.log").read_text()


def test_t2c_conflict_keeps_token_unburned(rbac_client, admin_h, mint):
    first = mint(rbac_client, admin_h)
    assert rbac_client.post(
        "/enroll", json={"agent_id": "a1", "token": first}
    ).status_code == 200

    second = mint(rbac_client, admin_h)
    conflict = rbac_client.post("/enroll", json={"agent_id": "a1", "token": second})
    assert conflict.status_code == 409

    reuse = rbac_client.post("/enroll", json={"agent_id": "a2", "token": second})
    assert reuse.status_code == 200


def test_t2d_garbage_token_for_existing_id_is_403(rbac_client, admin_h, mint):
    token = mint(rbac_client, admin_h)
    rbac_client.post("/enroll", json={"agent_id": "a1", "token": token})
    resp = rbac_client.post("/enroll", json={"agent_id": "a1", "token": "garbage"})
    assert resp.status_code == 403


def test_t2e_bound_token_wrong_id_is_403(rbac_client, admin_h, mint):
    token = mint(rbac_client, admin_h, agent_id="a1")
    resp = rbac_client.post("/enroll", json={"agent_id": "a2", "token": token})
    assert resp.status_code == 403


def test_t2f_legacy_db_migration_and_reclaim(tmp_path, settings_factory):
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE agents(id TEXT PRIMARY KEY, tags TEXT NOT NULL DEFAULT '', "
        "enrolled_at TEXT NOT NULL)"
    )
    conn.execute("INSERT INTO agents VALUES('legacy','linux','2020-01-01')")
    conn.commit()
    conn.close()

    settings = settings_factory(db_path=str(db), insecure_dev=True, api_tokens_json="")
    store = Store(str(db))
    assert "secret_hash" in [r[1] for r in store._conn.execute("PRAGMA table_info(agents)")]

    from fastapi.testclient import TestClient

    with TestClient(create_app(settings)) as client:
        assert client.post("/agent/poll", json={}).status_code == 401

        bound = client.post("/tokens", json={"agent_id": "legacy"}).json()["token"]
        reclaim = client.post(
            "/enroll", json={"agent_id": "legacy", "token": bound, "tags": "newtag"}
        )
        assert reclaim.status_code == 200
        agent_token = reclaim.json()["agent_token"]
        tags = fetchall(tmp_path / "legacy.db", "SELECT tags FROM agents WHERE id='legacy'")
        assert tags[0][0] == "linux"
        entry = next(e for e in _audit_entries(client) if e["event"] == "agent_enrolled")
        assert entry["detail"]["tags"] == "linux"
        assert entry["detail"]["reclaimed"] is True
        assert entry["detail"]["bound"] is True
        assert client.post("/agent/poll", headers=_ah(agent_token), json={}).status_code == 200

        unbound = client.post("/tokens").json()["token"]
        assert client.post(
            "/enroll", json={"agent_id": "legacy", "token": unbound}
        ).status_code == 409


def test_t2g_concurrent_same_id_enroll_one_wins(tmp_path, settings_factory):
    from shadowgate.server.store import EnrollOutcome

    store = Store(settings_factory(insecure_dev=True).db_path)
    t1 = store.mint_token()
    t2 = store.mint_token()
    outcomes: list[EnrollOutcome] = []
    barrier = threading.Barrier(2)

    def worker(token: str) -> None:
        barrier.wait()
        outcome, _ = store.enroll_agent("race", token, "")
        outcomes.append(outcome)

    threads = [threading.Thread(target=worker, args=(t,)) for t in (t1, t2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(o.value for o in outcomes) == ["conflict", "enrolled"]


def test_t2g2_concurrent_bound_reclaim_one_wins(tmp_path, settings_factory):
    from shadowgate.server.store import EnrollOutcome

    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE agents(id TEXT PRIMARY KEY, tags TEXT NOT NULL DEFAULT '', "
        "enrolled_at TEXT NOT NULL)"
    )
    conn.execute("INSERT INTO agents VALUES('legacy','linux','2020-01-01')")
    conn.commit()
    conn.close()

    store = Store(str(db))
    t1 = store.mint_token(agent_id="legacy")
    t2 = store.mint_token(agent_id="legacy")
    outcomes: list[EnrollOutcome] = []
    barrier = threading.Barrier(2)

    def worker(token: str) -> None:
        barrier.wait()
        outcome, _ = store.enroll_agent("legacy", token, "")
        outcomes.append(outcome)

    threads = [threading.Thread(target=worker, args=(t,)) for t in (t1, t2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(o.value for o in outcomes) == ["conflict", "enrolled"]


def test_t2h_agent_routes_require_header(rbac_client, admin_h, op_h, enroll):
    agent_token = enroll(rbac_client, admin_h, "a1").agent_token
    jid = rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=op_h
    ).json()["job_id"]

    before = _audit_events(rbac_client)
    assert rbac_client.post("/agent/poll", json={}).status_code == 401
    assert rbac_client.post(
        "/agent/result", json={"job_id": jid, "ok": True}
    ).status_code == 401
    assert _audit_events(rbac_client) == before
    assert agent_token


def test_t2i_other_agent_cannot_claim(rbac_client, admin_h, op_h, enroll, agent_h, tmp_path):
    enroll(rbac_client, admin_h, "a1")
    a2 = enroll(rbac_client, admin_h, "a2").agent_token
    jid = rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=op_h
    ).json()["job_id"]

    poll = rbac_client.post("/agent/poll", headers=agent_h(a2), json={})
    assert poll.json()["job"] is None
    rows = fetchall(tmp_path / "sg.db", "SELECT status FROM qjobs WHERE id=?", (jid,))
    assert rows[0][0] == "queued"


def test_t2j_other_agent_cannot_complete(rbac_client, admin_h, op_h, enroll, agent_h, tmp_path):
    a1 = enroll(rbac_client, admin_h, "a1").agent_token
    a2 = enroll(rbac_client, admin_h, "a2").agent_token
    jid = rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=op_h
    ).json()["job_id"]
    rbac_client.post("/agent/poll", headers=agent_h(a1), json={})

    before = _audit_events(rbac_client)
    resp = rbac_client.post(
        "/agent/result", headers=agent_h(a2), json={"job_id": jid, "ok": True}
    )
    assert resp.status_code == 404
    rows = fetchall(tmp_path / "sg.db", "SELECT status FROM qjobs WHERE id=?", (jid,))
    assert rows[0][0] == "running"
    assert _audit_events(rbac_client) == before


def test_t2k_forged_failure_does_not_fail_run(
    rbac_client, admin_h, op_h, enroll, agent_h
):
    a1 = enroll(rbac_client, admin_h, "a1", tags="linux").agent_token
    a2 = enroll(rbac_client, admin_h, "a2", tags="linux").agent_token
    rbac_client.post("/runbooks", json=RUNBOOK, headers=admin_h)
    run_id = rbac_client.post("/runs", json={"runbook": "demo"}, headers=op_h).json()["run_id"]

    job = rbac_client.post("/agent/poll", headers=agent_h(a1), json={}).json()["job"]
    assert job["action"] == "system_info"

    resp = rbac_client.post(
        "/agent/result", headers=agent_h(a2), json={"job_id": job["id"], "ok": False}
    )
    assert resp.status_code == 404
    assert rbac_client.get(f"/runs/{run_id}", headers=op_h).json()["status"] == "running"
    assert "compensation_enqueued" not in _audit_events(rbac_client)
    assert a2


def test_t2l_duplicate_result_is_idempotent(rbac_client, admin_h, op_h, enroll, agent_h):
    a1 = enroll(rbac_client, admin_h, "a1").agent_token
    jid = rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=op_h
    ).json()["job_id"]
    rbac_client.post("/agent/poll", headers=agent_h(a1), json={})

    first = rbac_client.post(
        "/agent/result", headers=agent_h(a1), json={"job_id": jid, "ok": True}
    )
    second = rbac_client.post(
        "/agent/result", headers=agent_h(a1), json={"job_id": jid, "ok": True}
    )
    assert first.json()["status"] == "recorded"
    assert second.json()["status"] == "duplicate"
    assert _audit_events(rbac_client).count("job_completed") == 1


def test_t2m_conflicting_result_is_409(rbac_client, admin_h, op_h, enroll, agent_h, tmp_path):
    a1 = enroll(rbac_client, admin_h, "a1").agent_token
    jid = rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=op_h
    ).json()["job_id"]
    rbac_client.post("/agent/poll", headers=agent_h(a1), json={})
    rbac_client.post("/agent/result", headers=agent_h(a1), json={"job_id": jid, "ok": True})

    resp = rbac_client.post(
        "/agent/result", headers=agent_h(a1), json={"job_id": jid, "ok": False}
    )
    assert resp.status_code == 409
    rows = fetchall(tmp_path / "sg.db", "SELECT status FROM qjobs WHERE id=?", (jid,))
    assert rows[0][0] == "done"


def test_t2n_unknown_job_is_404(rbac_client, admin_h, enroll, agent_h):
    a1 = enroll(rbac_client, admin_h, "a1").agent_token
    before = _audit_events(rbac_client)
    resp = rbac_client.post(
        "/agent/result", headers=agent_h(a1), json={"job_id": "nope", "ok": True}
    )
    assert resp.status_code == 404
    assert _audit_events(rbac_client) == before


def test_t2o_credentials_not_interchangeable(rbac_client, admin_h, enroll, agent_h):
    agent_token = enroll(rbac_client, admin_h, "a1").agent_token
    as_bearer = {"Authorization": f"Bearer {agent_token}"}
    assert rbac_client.get("/agents", headers=as_bearer).status_code == 401
    assert rbac_client.post("/agent/poll", headers=_ah("tok-op"), json={}).status_code == 401


class _Handler:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.poll_mode = "job"
        self.result_mode = "recorded"
        self.result_calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/agent/poll":
            if self.poll_mode == "job":
                return httpx.Response(
                    200, json={"job": {"id": "j1", "action": "system_info", "params": {}}}
                )
            if self.poll_mode == "nonjson":
                return httpx.Response(200, text="not json")
            if self.poll_mode == "garbage":
                return httpx.Response(200, json={"job": "garbage"})
            if self.poll_mode == "badid":
                return httpx.Response(200, json={"job": {"id": 1, "action": "system_info"}})
            return httpx.Response(200, json={"job": None})
        if request.url.path == "/agent/result":
            self.result_calls += 1
            mode = self.result_mode
            if mode == "500":
                return httpx.Response(500)
            if mode == "422":
                return httpx.Response(422)
            if mode == "401":
                return httpx.Response(401)
            if mode == "duplicate":
                return httpx.Response(200, json={"status": "duplicate"})
            if mode == "unknown":
                return httpx.Response(200, json={"x": 1})
            if mode == "nonjson":
                return httpx.Response(200, text="not json")
            return httpx.Response(200, json={"status": "recorded"})
        return httpx.Response(404)


def _executor() -> Executor:
    registry = Registry()
    load_builtins(registry)
    return Executor(registry, agent_id="a1")


def test_t2p_poller_sends_header_and_handles_duplicate():
    handler = _Handler()
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))

    assert poller.poll_once(client) is True
    assert any(r.headers.get(AGENT_HEADER) == "secret" for r in handler.requests)
    result_reqs = [r for r in handler.requests if r.url.path == "/agent/result"]
    assert result_reqs and result_reqs[0].headers.get(AGENT_HEADER) == "secret"

    handler.result_mode = "duplicate"
    assert poller.poll_once(client) is True


def test_t2p_poller_raises_on_401():
    handler = _Handler()
    handler.result_mode = "401"
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    with pytest.raises(AgentAuthError):
        poller.poll_once(client)



class _FlakyAuth(_Handler):
    """Answers /agent/poll with ``status`` for the first ``failures`` calls."""

    def __init__(self, failures: int, status: int = 401) -> None:
        super().__init__()
        self.failures = failures
        self.status = status
        self.poll_calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/agent/poll":
            self.poll_calls += 1
            if self.poll_calls <= self.failures:
                self.requests.append(request)
                return httpx.Response(self.status)
        return super().__call__(request)


def test_v1_poller_survives_transient_401():
    handler = _FlakyAuth(failures=3)
    handler.poll_mode = "job"
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    assert [poller.poll_once(client) for _ in range(3)] == [False, False, False]
    assert poller.poll_once(client) is True  # recovered; the job ran and was reported
    assert handler.result_calls == 1


def test_v1_poller_success_resets_the_401_budget():
    handler = _FlakyAuth(failures=0)
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    for _ in range(3):  # 3 x (3 rejections, then a success) never exceeds the budget
        handler.failures, handler.poll_calls = 3, 0
        for _ in range(4):
            poller.poll_once(client)


def test_v1_poller_stops_after_persistent_401():
    handler = _FlakyAuth(failures=10**6)
    poller = Poller(_executor(), "http://server", agent_token="secret",
                    retry_backoff=0, auth_retries=2)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    assert poller.poll_once(client) is False
    assert poller.poll_once(client) is False
    with pytest.raises(AgentAuthError):
        poller.poll_once(client)


def test_v1_poller_stops_immediately_on_403():
    handler = _FlakyAuth(failures=1, status=403)
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    with pytest.raises(AgentAuthError):
        poller.poll_once(client)

def test_t2p_poller_retries_result_after_500():
    handler = _Handler()
    handler.result_mode = "500"
    poller = Poller(
        _executor(),
        "http://server",
        agent_token="secret",
        result_retries=2,
        retry_backoff=0,
    )
    client = poller.make_client(transport=httpx.MockTransport(handler))
    poller.poll_once(client)
    assert handler.result_calls == 3


@pytest.mark.parametrize("mode", ["unknown", "nonjson"])
def test_t2p_result_2xx_clears_pending(mode):
    handler = _Handler()
    handler.result_mode = mode
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))

    assert poller.poll_once(client) is True
    handler.poll_mode = "idle"
    before = handler.result_calls
    assert poller.poll_once(client) is False
    assert handler.result_calls == before


def test_t2p_result_422_drops_pending():
    handler = _Handler()
    handler.result_mode = "422"
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))

    assert poller.poll_once(client) is True
    handler.poll_mode = "idle"
    before = handler.result_calls
    assert poller.poll_once(client) is False
    assert handler.result_calls == before


def test_t2p_poll_nonjson_returns_false():
    handler = _Handler()
    handler.poll_mode = "nonjson"
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    assert poller.poll_once(client) is False


@pytest.mark.parametrize("mode", ["garbage", "badid"])
def test_t2p_poll_invalid_job_returns_false(mode):
    handler = _Handler()
    handler.poll_mode = mode
    poller = Poller(_executor(), "http://server", agent_token="secret", retry_backoff=0)
    client = poller.make_client(transport=httpx.MockTransport(handler))
    assert poller.poll_once(client) is False


def test_t2q_expired_token_is_403(rbac_client, tmp_path):
    store = Store(str(tmp_path / "sg.db"))
    expired = store.mint_token(ttl_minutes=-1)
    resp = rbac_client.post("/enroll", json={"agent_id": "a1", "token": expired})
    assert resp.status_code == 403


def test_t2r_tokens_empty_body_unbound(rbac_client, admin_h):
    resp = rbac_client.post("/tokens", headers=admin_h, json={})
    assert resp.status_code == 200
    token = resp.json()["token"]
    enroll = rbac_client.post("/enroll", json={"agent_id": "fresh", "token": token})
    assert enroll.status_code == 200
    assert enroll.json()["agent_token"]


def test_t2s_result_missing_job_id_is_422(rbac_client, admin_h, enroll, agent_h):
    agent_token = enroll(rbac_client, admin_h, "a1").agent_token
    before = _audit_events(rbac_client)
    resp = rbac_client.post(
        "/agent/result", headers=agent_h(agent_token), json={"ok": True}
    )
    assert resp.status_code == 422
    assert _audit_events(rbac_client) == before
