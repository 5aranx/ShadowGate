import json
from pathlib import Path

import pytest

from shadowgate.server.audit import AuditLog, _canonical, _digest


def test_chain_verifies_and_tamper_detected(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    log.append("job_enqueued", actor="admin", target="agent-1", detail={"action": "system_info"})
    log.append("agent_enrolled", actor="agent-1", target="server")
    log.append("job_completed", actor="agent-1", target="job-1", detail={"ok": True})

    assert log.verify_chain() is True

    # tamper with an entry
    lines = (tmp_path / "audit.log").read_text().splitlines()
    entry = json.loads(lines[1])
    entry["detail"] = {"ok": False}
    lines[1] = json.dumps(entry)
    (tmp_path / "audit.log").write_text("\n".join(lines) + "\n")

    assert log.verify_chain() is False


# --- T12: head anchor, verification detail, O(1) appends -----------------------------

def _log_with(tmp_path: Path, n: int) -> AuditLog:
    log = AuditLog(tmp_path / "audit.log")
    for i in range(n):
        log.append("probe", actor="t", target=str(i))
    return log


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines()


def test_intact_log_verifies_with_detail(tmp_path):
    result = _log_with(tmp_path, 3).verify()
    assert result.as_dict() == {"ok": True, "entries": 3, "verified": 3, "anchored": 3,
                                "error": None}


@pytest.mark.parametrize("keep", [2, 0])
def test_removing_newest_entries_is_detected(tmp_path, keep):
    log = _log_with(tmp_path, 3)
    lines = _lines(log.path)[:keep]
    log.path.write_text("".join(line + "\n" for line in lines))
    result = log.verify()
    assert not result.ok and result.verified == keep and result.anchored == 3
    assert "removed" in (result.error or "")
    assert log.verify_chain() is False


def test_rewritten_tail_is_detected(tmp_path):
    log = _log_with(tmp_path, 3)
    lines = _lines(log.path)[:2]
    log.path.write_text("".join(line + "\n" for line in lines))
    forged = AuditLog(tmp_path / "audit.log")
    # a forger re-extends the cut log with a valid-looking chain of the same length
    forged_entry = {"ts": "x", "event": "forged", "actor": "a", "target": "t", "detail": {},
                    "prev": json.loads(lines[-1])["hash"]}
    forged_entry["hash"] = _digest(_canonical(forged_entry))
    with log.path.open("a") as f:
        f.write(json.dumps(forged_entry) + "\n")
    result = forged.verify()
    assert not result.ok and "rewritten" in (result.error or "")


def test_mid_chain_edit_reports_where_verification_stopped(tmp_path):
    log = _log_with(tmp_path, 4)
    lines = _lines(log.path)
    entry = json.loads(lines[2])
    entry["target"] = "edited"
    lines[2] = json.dumps(entry)
    log.path.write_text("\n".join(lines) + "\n")
    result = log.verify()
    assert (result.ok, result.verified) == (False, 2)
    assert "entry 3" in (result.error or "")


def test_corrupt_line_is_reported_not_raised(tmp_path):
    log = _log_with(tmp_path, 2)
    with log.path.open("a") as f:
        f.write("{not json\n")
    assert log.verify().ok is False
    assert log.entries()[-1] == {"corrupt": "{not json"}


def test_missing_anchor_is_detected(tmp_path):
    log = _log_with(tmp_path, 2)
    log.anchor_path.unlink()
    result = log.verify()
    assert not result.ok and "missing" in (result.error or "")


def test_append_after_truncation_keeps_the_evidence(tmp_path):
    log = _log_with(tmp_path, 3)
    lines = _lines(log.path)[:1]
    log.path.write_text(lines[0] + "\n")

    log.append("after", actor="t", target="x")  # the server keeps running...
    result = log.verify()
    assert not result.ok  # ...but the log stays marked as tampered
    assert "truncated or rewritten" in (result.error or "")
    events = [e["event"] for e in log.entries()]
    assert events == ["probe", "audit_anchor_mismatch", "after"]
    mismatch = log.entries()[1]["detail"]
    assert mismatch == {"reason": "entries removed", "anchored_entries": 3, "found_entries": 1}
    kept = [p for p in tmp_path.iterdir() if p.name.startswith("audit.log.head.")]
    assert len(kept) == 1 and json.loads(kept[0].read_text())["count"] == 3


def test_existing_log_without_anchor_is_adopted(tmp_path):
    log = _log_with(tmp_path, 2)
    log.anchor_path.unlink()
    adopted = AuditLog(log.path)  # e.g. first start after upgrading
    assert adopted.verify().ok and adopted.verify().anchored == 2


def test_append_does_not_reread_the_log(tmp_path, monkeypatch):
    log = _log_with(tmp_path, 1)  # head now cached
    reads: list[Path] = []
    original = Path.read_bytes

    def counting(self: Path) -> bytes:
        reads.append(self)
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", counting)
    for i in range(50):
        log.append("probe", actor="t", target=str(i))
    assert reads == []
    monkeypatch.undo()
    assert log.verify().ok and log.verify().entries == 51


def test_two_handles_in_one_process_share_the_head(tmp_path):
    first = _log_with(tmp_path, 1)
    second = AuditLog(first.path)
    second.append("from-second", actor="t", target="x")
    first.append("from-first", actor="t", target="y")
    assert first.verify().ok and first.verify().entries == 3


def test_audit_endpoint_reports_verification_detail(rbac_client):
    resp = rbac_client.get("/audit?verify=true", headers={"Authorization": "Bearer tok-view"})
    body = resp.json()
    assert body["verified"] is True
    assert body["verification"]["ok"] is True and body["verification"]["error"] is None
