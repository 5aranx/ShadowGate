"""Concurrency regressions (T11 / T12 append lock; findings E1, E2 and V1).

E1: one sqlite3 connection was shared across FastAPI's threadpool without a lock, which
    produced 500s, sqlite3 misuse errors and jobs left ``running`` forever.
V1: the same race made a valid agent credential look invalid (spurious 401).
E2: concurrent audit appends read the same head and forked the hash chain.

The races are timing dependent, so each test repeats the load several times; on the
unfixed tree every one of them failed within the first few rounds.
"""

from __future__ import annotations

import threading
import uuid
from collections import Counter
from collections.abc import Callable
from typing import Any

from conftest import TOKENS, _paths
from fastapi.testclient import TestClient

from shadowgate.config import Settings
from shadowgate.server.app import create_app
from shadowgate.server.audit import AuditLog
from shadowgate.server.store import Store

AGENTS = 5
JOBS_PER_AGENT = 8
ROUNDS = 4
ADMIN = {"Authorization": "Bearer tok-admin"}
OPERATOR = {"Authorization": "Bearer tok-op"}


def _run_threads(count: int, target: Callable[[int], None]) -> None:
    start = threading.Barrier(count)
    errors: list[BaseException] = []

    def wrapped(index: int) -> None:
        try:
            start.wait()
            target(index)
        except BaseException as exc:  # surfaced below; a thread can't fail the test
            errors.append(exc)

    threads = [threading.Thread(target=wrapped, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads), "worker thread hung"
    assert not errors, errors


def test_concurrent_agents_over_http_get_no_errors_and_strand_no_jobs(tmp_path):
    settings = Settings(**_paths(tmp_path, api_tokens_json=TOKENS, rate_limit_per_minute=1000))
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        tokens: list[str] = []
        for i in range(AGENTS):
            invite = client.post("/tokens", headers=ADMIN).json()["token"]
            resp = client.post("/enroll", json={"agent_id": f"a{i}", "token": invite})
            assert resp.status_code == 200, resp.text
            tokens.append(resp.json()["agent_token"])

        statuses: Counter[int] = Counter()
        lock = threading.Lock()

        def agent(index: int) -> None:
            header = {"X-ShadowGate-Agent-Token": tokens[index]}
            done = 0
            for _ in range(JOBS_PER_AGENT * 3):  # bounded: a lost job can't hang the test
                poll = client.post("/agent/poll", headers=header, json={})
                with lock:
                    statuses[poll.status_code] += 1
                if poll.status_code != 200:
                    continue
                job = poll.json()["job"]
                if job is None:
                    if done == JOBS_PER_AGENT:
                        return
                    continue
                result = client.post("/agent/result", headers=header,
                                     json={"job_id": job["id"], "ok": True})
                with lock:
                    statuses[result.status_code] += 1
                done += 1

        for _ in range(ROUNDS):
            for i in range(AGENTS):
                for _ in range(JOBS_PER_AGENT):
                    resp = client.post("/jobs", headers=OPERATOR,
                                       json={"agent_id": f"a{i}", "action": "system_info"})
                    assert resp.status_code == 200, resp.text

            _run_threads(AGENTS, agent)
            assert set(statuses) == {200}, dict(statuses)  # no 401 (V1), no 500 (E1)

        stats = client.get("/jobs", headers=OPERATOR).json()["stats"]
        assert stats == {"done": AGENTS * JOBS_PER_AGENT * ROUNDS}, stats  # nothing stranded
        assert client.get("/audit?verify=true", headers=OPERATOR).json()["verified"] is True


def test_concurrent_claims_on_one_store_are_exactly_once(tmp_path):
    store = Store(str(tmp_path / "sg.db"), audit=AuditLog(tmp_path / "audit.log"))
    workers, jobs_per_worker = 20, 40
    for w in range(workers):
        for _ in range(jobs_per_worker):
            store.queue.enqueue(str(uuid.uuid4()), f"w{w}", "system_info", {})

    claimed: list[str] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        while (job := store.queue.claim_next(f"w{index}")) is not None:
            store.queue.complete(job.id, agent_id=f"w{index}", success=True, data={})
            with lock:
                claimed.append(job.id)

    _run_threads(workers, worker)
    assert len(claimed) == len(set(claimed)) == workers * jobs_per_worker
    assert store.queue.stats() == {"done": workers * jobs_per_worker}


def test_concurrent_audit_appends_keep_one_chain(tmp_path):
    path = tmp_path / "audit.log"
    logs = [AuditLog(path), AuditLog(path)]  # two handles on one file share the lock
    threads, per_thread = 8, 25

    def writer(index: int) -> None:
        for n in range(per_thread):
            logs[index % 2].append("probe", actor=f"t{index}", target=str(n))

    _run_threads(threads, writer)
    entries = logs[0].entries()
    assert len(entries) == threads * per_thread
    assert logs[0].verify_chain() is True


def test_store_reads_are_consistent_under_concurrent_writes(tmp_path):
    store = Store(str(tmp_path / "sg.db"), audit=AuditLog(tmp_path / "audit.log"))
    outcome, secret = store.enroll_agent("a1", store.mint_token(), "")
    assert secret is not None, outcome
    misses: list[Any] = []

    def worker(index: int) -> None:
        for _ in range(200):
            if index % 2:
                store.queue.enqueue(str(uuid.uuid4()), "a1", "system_info", {})
            elif store.authenticate_agent(secret) != "a1":
                misses.append(index)

    _run_threads(8, worker)
    assert not misses
