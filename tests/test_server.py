from conftest import AGENT_HEADER


def _ah(token: str) -> dict[str, str]:
    return {AGENT_HEADER: token}


def test_enroll_token_burned_once(open_client):
    token = open_client.post("/tokens").json()["token"]
    r1 = open_client.post(
        "/enroll", json={"agent_id": "a1", "token": token, "tags": "linux,lab"}
    )
    assert r1.status_code == 200
    assert r1.json()["agent_token"]
    r2 = open_client.post("/enroll", json={"agent_id": "a2", "token": token})
    assert r2.status_code == 403


def test_job_lifecycle_and_audit(open_client):
    token = open_client.post("/tokens").json()["token"]
    enrolled = open_client.post(
        "/enroll", json={"agent_id": "a1", "token": token, "tags": "linux"}
    )
    agent_token = enrolled.json()["agent_token"]
    jid = open_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}
    ).json()["job_id"]

    poll = open_client.post("/agent/poll", headers=_ah(agent_token), json={}).json()
    assert poll["job"] is not None
    assert poll["job"]["id"] == jid
    assert poll["job"]["action"] == "system_info"

    res = open_client.post(
        "/agent/result",
        headers=_ah(agent_token),
        json={"job_id": jid, "ok": True, "data": {"system": "Linux"}},
    )
    assert res.status_code == 200

    stats = open_client.get("/jobs").json()["stats"]
    assert stats.get("done") == 1

    audit = open_client.get("/audit", params={"verify": True}).json()
    assert audit["verified"] is True
    events = [e["event"] for e in audit["entries"]]
    assert events == ["agent_enrolled", "job_enqueued", "job_claimed", "job_completed"]


def test_poll_only_claims_own_jobs(open_client):
    t1 = open_client.post("/tokens").json()["token"]
    t2 = open_client.post("/tokens").json()["token"]
    a1 = open_client.post(
        "/enroll", json={"agent_id": "a1", "token": t1}
    ).json()["agent_token"]
    a2 = open_client.post(
        "/enroll", json={"agent_id": "a2", "token": t2}
    ).json()["agent_token"]
    open_client.post("/jobs", json={"agent_id": "a1", "action": "system_info"})
    poll = open_client.post("/agent/poll", headers=_ah(a2), json={}).json()
    assert poll["job"] is None
    poll = open_client.post("/agent/poll", headers=_ah(a1), json={}).json()
    assert poll["job"] is not None
