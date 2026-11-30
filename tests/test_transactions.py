"""T11 transaction boundaries: a failure part-way through an operation leaves no
partial state, and a retry succeeds.

Each test injects one failure (the audit write, the run engine, or an enqueue) between
what used to be separate commit points.
"""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from conftest import TOKENS, _paths, fetchall
from fastapi.testclient import TestClient

from shadowgate.config import Settings
from shadowgate.server.app import create_app
from shadowgate.server.audit import AuditLog
from shadowgate.server.db import Transaction
from shadowgate.server.orchestrator import parse_runbook
from shadowgate.server.store import Store

ADMIN = {"Authorization": "Bearer tok-admin"}
OPERATOR = {"Authorization": "Bearer tok-op"}


class Boom(Exception):
    pass


def fail_once(monkeypatch: pytest.MonkeyPatch, obj: Any, name: str,
              when: Any = lambda *a, **k: True) -> list[int]:
    """Make ``obj.name`` raise Boom the first time ``when(*args)`` is true."""
    original = getattr(obj, name)
    fired: list[int] = []

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not fired and when(*args, **kwargs):
            fired.append(1)
            raise Boom(name)
        return original(*args, **kwargs)

    monkeypatch.setattr(obj, name, wrapper)
    return fired


def on_event(event: str) -> Any:
    return lambda ev, *a, **k: ev == event


@pytest.fixture
def app_client(tmp_path):
    settings = Settings(**_paths(tmp_path, api_tokens_json=TOKENS))
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def agent(app_client) -> dict[str, str]:
    invite = app_client.post("/tokens", headers=ADMIN).json()["token"]
    resp = app_client.post("/enroll", json={"agent_id": "a1", "token": invite})
    return {"X-ShadowGate-Agent-Token": resp.json()["agent_token"]}


def _store(client: TestClient) -> Store:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return store


def _events(client: TestClient, event: str) -> int:
    entries = client.get("/audit", headers=OPERATOR).json()["entries"]
    return sum(1 for e in entries if e["event"] == event)


def _queue_job(client: TestClient) -> str:
    resp = client.post("/jobs", headers=OPERATOR, json={"agent_id": "a1", "action": "system_info"})
    assert resp.status_code == 200
    return str(resp.json()["job_id"])


def test_enqueue_rolls_back_when_audit_fails(monkeypatch, app_client, agent):
    fail_once(monkeypatch, _store(app_client).audit, "append", on_event("job_enqueued"))
    resp = app_client.post("/jobs", headers=OPERATOR,
                           json={"agent_id": "a1", "action": "system_info"})
    assert resp.status_code == 500
    assert app_client.get("/jobs", headers=OPERATOR).json()["stats"] == {}


def test_claim_rolls_back_when_audit_fails(monkeypatch, app_client, agent):
    job_id = _queue_job(app_client)
    fail_once(monkeypatch, _store(app_client).audit, "append", on_event("job_claimed"))
    assert app_client.post("/agent/poll", headers=agent, json={}).status_code == 500
    assert app_client.get("/jobs", headers=OPERATOR).json()["stats"] == {"queued": 1}

    retry = app_client.post("/agent/poll", headers=agent, json={})  # not stranded
    assert retry.status_code == 200 and retry.json()["job"]["id"] == job_id


@pytest.mark.parametrize("failing", ["audit", "engine"])
def test_result_rolls_back_and_retry_is_recorded(monkeypatch, app_client, agent, failing):
    job_id = _queue_job(app_client)
    assert app_client.post("/agent/poll", headers=agent, json={}).json()["job"]["id"] == job_id
    store = _store(app_client)
    if failing == "audit":
        fail_once(monkeypatch, store.audit, "append", on_event("job_completed"))
    else:
        fail_once(monkeypatch, store.engine, "on_job_result")

    body = {"job_id": job_id, "ok": True}
    assert app_client.post("/agent/result", headers=agent, json=body).status_code == 500
    assert app_client.get("/jobs", headers=OPERATOR).json()["stats"] == {"running": 1}

    retry = app_client.post("/agent/result", headers=agent, json=body)
    assert retry.json() == {"status": "recorded"}  # previously: "duplicate", run stuck
    assert app_client.get("/jobs", headers=OPERATOR).json()["stats"] == {"done": 1}
    assert _events(app_client, "job_completed") == 1


def test_result_retry_advances_the_run(monkeypatch, app_client, agent):
    spec = {"name": "two", "steps": [
        {"name": "first", "action": "system_info"},
        {"name": "second", "action": "system_info", "depends_on": ["first"]},
    ]}
    assert app_client.post("/runbooks", headers=ADMIN, json=spec).status_code == 200
    run_id = app_client.post("/runs", headers=OPERATOR, json={"runbook": "two"}).json()["run_id"]
    first = app_client.post("/agent/poll", headers=agent, json={}).json()["job"]

    fail_once(monkeypatch, _store(app_client).engine, "on_job_result")
    body = {"job_id": first["id"], "ok": True}
    assert app_client.post("/agent/result", headers=agent, json=body).status_code == 500
    assert app_client.post("/agent/result", headers=agent, json=body).json()["status"] == "recorded"

    second = app_client.post("/agent/poll", headers=agent, json={}).json()["job"]
    assert second is not None  # the engine ran on the retry and scheduled step two
    app_client.post("/agent/result", headers=agent, json={"job_id": second["id"], "ok": True})
    status = app_client.get(f"/runs/{run_id}", headers=OPERATOR).json()
    assert status["status"] == "done", status


def test_enrollment_rolls_back_when_audit_fails(monkeypatch, app_client, tmp_path):
    invite = app_client.post("/tokens", headers=ADMIN).json()["token"]
    fail_once(monkeypatch, _store(app_client).audit, "append", on_event("agent_enrolled"))
    body = {"agent_id": "a1", "token": invite}
    assert app_client.post("/enroll", json=body).status_code == 500
    assert app_client.get("/agents", headers=OPERATOR).json()["agents"] == []
    assert fetchall(tmp_path / "sg.db", "SELECT burned_at FROM enroll_tokens") == [(None,)]

    retry = app_client.post("/enroll", json=body)  # the token was not burned
    assert retry.status_code == 200 and retry.json()["agent_token"]


def test_start_run_is_all_or_nothing(monkeypatch, tmp_path):
    store = Store(str(tmp_path / "sg.db"), audit=AuditLog(tmp_path / "audit.log"))
    agents = [{"id": f"a{i}", "tags": ""} for i in range(3)]
    runbook = parse_runbook('{"name": "fan", "steps": [{"name": "s", "action": "system_info"}]}')
    store.engine.register_runbook(runbook, '{"name": "fan"}')

    calls: list[int] = []
    def second_call(*args: Any, **kwargs: Any) -> bool:
        calls.append(1)
        return len(calls) == 2

    fail_once(monkeypatch, store.queue, "enqueue", second_call)
    with pytest.raises(Boom):
        store.engine.start_run(runbook, agents)

    db = tmp_path / "sg.db"
    for table in ("runs", "run_steps", "run_step_agents", "run_jobs", "qjobs"):
        assert fetchall(db, f"SELECT COUNT(*) FROM {table}") == [(0,)], table
    assert store.engine.start_run(runbook, agents)  # works once the fault is gone
    assert store.queue.stats() == {"queued": 3}


def test_swallowed_nested_failure_never_commits(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "t.db"), check_same_thread=False)
    conn.execute("CREATE TABLE t(x)")
    conn.commit()
    tx = Transaction(conn)
    with pytest.raises(RuntimeError, match="nested operation failed"), tx:
        conn.execute("INSERT INTO t VALUES (1)")
        try:
            with tx:
                conn.execute("INSERT INTO t VALUES (2)")
                raise Boom
        except Boom:
            pass
    assert conn.execute("SELECT COUNT(*) FROM t").fetchone() == (0,)

    with tx:  # the transaction is usable again afterwards
        conn.execute("INSERT INTO t VALUES (3)")
    assert conn.execute("SELECT x FROM t").fetchall() == [(3,)]


def test_audit_file_failure_at_commit_rolls_back_the_database(monkeypatch, app_client, agent):
    job_id = _queue_job(app_client)
    fail_once(monkeypatch, _store(app_client).audit, "_write")
    assert app_client.post("/agent/poll", headers=agent, json={}).status_code == 500
    assert app_client.get("/jobs", headers=OPERATOR).json()["stats"] == {"queued": 1}
    assert app_client.post("/agent/poll", headers=agent, json={}).json()["job"]["id"] == job_id
    assert _events(app_client, "job_claimed") == 1
    assert app_client.get("/audit?verify=true", headers=OPERATOR).json()["verified"] is True
