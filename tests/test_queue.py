import threading

from shadowgate.server.queue import CompletionOutcome, SqlQueue


def test_concurrent_claim_exactly_once(tmp_path):
    q = SqlQueue(str(tmp_path / "q.db"))
    n_workers = 8
    n_jobs = 40
    for i in range(n_jobs):
        q.enqueue(f"job-{i}", "agent-a", "system_info", {})

    claimed: list[str] = []
    lock = threading.Lock()

    def worker():
        local_q = SqlQueue(str(tmp_path / "q.db"))
        while True:
            job = local_q.claim_next("agent-a")
            if job is None:
                return
            with lock:
                claimed.append(job.id)
            outcome = local_q.complete(
                job.id, agent_id="agent-a", success=True, data={}
            )
            assert outcome == CompletionOutcome.ACCEPTED

    threads = [threading.Thread(target=worker) for _ in range(n_workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(claimed) == n_jobs, f"expected {n_jobs} claims, got {len(claimed)}"
    assert len(set(claimed)) == n_jobs, f"duplicate claims: {len(claimed) - len(set(claimed))}"
    assert q.stats().get("done") == n_jobs


def test_scoped_claim_and_wrong_owner(tmp_path):
    q = SqlQueue(str(tmp_path / "q.db"))
    q.enqueue("j1", "a1", "system_info", {})

    assert q.claim_next("a2") is None

    job = q.claim_next("a1")
    assert job is not None and job.id == "j1"

    wrong = q.complete("j1", agent_id="a2", success=True, data={})
    assert wrong == CompletionOutcome.NOT_FOUND

    right = q.complete("j1", agent_id="a1", success=True, data={})
    assert right == CompletionOutcome.ACCEPTED

    dup = q.complete("j1", agent_id="a1", success=True, data={})
    assert dup == CompletionOutcome.DUPLICATE

    conflict = q.complete("j1", agent_id="a1", success=False, data={})
    assert conflict == CompletionOutcome.CONFLICT
