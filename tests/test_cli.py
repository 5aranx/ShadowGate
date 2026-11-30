"""T10: the ``shadowgate`` command line (server, agent enroll/run, plugin list)."""

from __future__ import annotations

import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TOKENS, _paths

from shadowgate.agent.config import AgentConfig, AgentConfigError, load_config, write_config
from shadowgate.agent.poll import AgentAuthError, Poller
from shadowgate.cli import main as cli
from shadowgate.version import __version__

ADMIN = {"Authorization": "Bearer tok-admin"}
OPERATOR = {"Authorization": "Bearer tok-op"}


# --- top level ------------------------------------------------------------------------


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


@pytest.mark.parametrize("argv", [[], ["agent"], ["plugin"], ["bogus"]])
def test_missing_or_unknown_subcommand_exits_non_zero(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


def test_plugin_list_prints_builtins(capsys):
    assert cli.main(["plugin", "list"]) == 0
    assert capsys.readouterr().out.split() == [
        "disk_health", "file_fetch", "service_status", "system_info"
    ]


# --- server ---------------------------------------------------------------------------


@pytest.fixture
def fake_uvicorn(monkeypatch):
    import uvicorn

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append({"app": app, **kw}))
    return calls


def _server_env(monkeypatch, tmp_path: Path, tokens: str | None) -> None:
    for key, value in _paths(tmp_path).items():
        monkeypatch.setenv(f"SHADOWGATE_{key.upper()}", value)
    if tokens is not None:
        monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", tokens)


def test_server_starts_with_settings(monkeypatch, tmp_path, fake_uvicorn):
    _server_env(monkeypatch, tmp_path, TOKENS)
    assert cli.main(["server"]) == 0
    assert len(fake_uvicorn) == 1
    assert (fake_uvicorn[0]["host"], fake_uvicorn[0]["port"]) == ("127.0.0.1", 8080)


def test_server_flags_override_settings(monkeypatch, tmp_path, fake_uvicorn, capsys):
    _server_env(monkeypatch, tmp_path, TOKENS)
    assert cli.main(["server", "--host", "0.0.0.0", "--port", "9999", "--allow-plaintext"]) == 0
    assert (fake_uvicorn[0]["host"], fake_uvicorn[0]["port"]) == ("0.0.0.0", 9999)
    assert "without TLS" in capsys.readouterr().err


def test_server_without_tokens_refuses_to_start(monkeypatch, tmp_path, fake_uvicorn, capsys):
    _server_env(monkeypatch, tmp_path, None)
    assert cli.main(["server"]) == 2
    assert fake_uvicorn == []
    assert "refusing to start" in capsys.readouterr().err


# --- agent config file ----------------------------------------------------------------


def _config(server: str = "http://127.0.0.1:8080") -> AgentConfig:
    return AgentConfig(server_url=server, agent_id="a1", agent_token="s3cret")


def test_config_written_owner_only_and_never_overwritten(tmp_path):
    path = tmp_path / "sub" / "agent.json"
    write_config(path, _config())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_config(path) == _config()
    with pytest.raises(AgentConfigError, match="refusing to overwrite"):
        write_config(path, _config())


@pytest.mark.parametrize(
    ("content", "mode", "message"),
    [
        (None, 0o600, "not found"),
        ('{"server_url":"http://h","agent_id":"a1","agent_token":"t"}', 0o644, "other users"),
        ("not json", 0o600, "not valid JSON"),
        ('{"server_url":"http://h","agent_id":"a1"}', 0o600, "must contain"),
        ('{"server_url":"http://h","agent_id":"a1","agent_token":"t"}', 0o600, "plain HTTP"),
        ('{"server_url":"ftp://h","agent_id":"a1","agent_token":"t"}', 0o600, "http"),
        ('{"server_url":"http://h","agent_id":"a1","agent_token":" "}', 0o600, "agent_token"),
    ],
)
def test_agent_run_rejects_bad_config(tmp_path, capsys, content, mode, message):
    path = tmp_path / "agent.json"
    if content is not None:
        path.write_text(content)
        path.chmod(mode)
    assert cli.main(["agent", "run", "--config", str(path)]) == 2
    assert message in capsys.readouterr().err


# --- agent run ------------------------------------------------------------------------


@pytest.fixture
def config_file(tmp_path) -> Path:
    path = tmp_path / "agent.json"
    write_config(path, _config())
    return path


@pytest.mark.parametrize(
    ("raised", "code"), [(AgentAuthError("invalid agent credential"), 3), (KeyboardInterrupt(), 0)]
)
def test_agent_run_drives_poller(monkeypatch, config_file, raised, code):
    seen: list[Poller] = []

    def fake_run(self: Poller) -> None:
        seen.append(self)
        raise raised

    monkeypatch.setattr(Poller, "run", fake_run)
    assert cli.main(["agent", "run", "--config", str(config_file),
                     "--poll-interval", "0.5"]) == code
    poller = seen[0]
    assert (poller.server_url, poller.agent_token, poller.poll_interval) == (
        "http://127.0.0.1:8080", "s3cret", 0.5)
    assert poller.executor.agent_id == "a1"
    assert poller.executor.registry.names() == [
        "disk_health", "file_fetch", "service_status", "system_info"
    ]
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL  # handler restored


def test_agent_run_rejects_non_positive_interval(config_file):
    assert cli.main(["agent", "run", "--config", str(config_file), "--poll-interval", "0"]) == 2


# --- agent enroll (against an in-process server) --------------------------------------


@pytest.fixture
def enroll_via(monkeypatch, rbac_client):
    """Route the CLI's enrollment request into the test app and feed stdin."""
    sent: list[dict[str, Any]] = []

    def fake_post(url: str, *, json: dict[str, Any], timeout: float,
                  verify: Any) -> httpx.Response:
        assert url == "http://127.0.0.1:8080/enroll"
        sent.append(json)
        return rbac_client.post("/enroll", json=json)

    monkeypatch.setattr(cli.httpx, "post", fake_post)

    def run(stdin: str, config: Path, *extra: str) -> int:
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        return cli.main(["agent", "enroll", "--server", "http://127.0.0.1:8080",
                         "--agent-id", "a1", "--config", str(config), *extra])

    return run, sent


def test_enroll_saves_a_working_credential(enroll_via, rbac_client, tmp_path):
    run, sent = enroll_via
    invite = rbac_client.post("/tokens", headers=ADMIN).json()["token"]
    path = tmp_path / "agent.json"
    assert run(invite + "\n", path, "--tags", "role=web") == 0
    assert sent == [{"agent_id": "a1", "token": invite, "tags": "role=web"}]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    config = load_config(path)
    poll = rbac_client.post("/agent/poll", json={},
                            headers={"X-ShadowGate-Agent-Token": config.agent_token})
    assert poll.status_code == 200


def test_enroll_with_bad_token_writes_nothing(enroll_via, tmp_path, capsys):
    run, _ = enroll_via
    path = tmp_path / "agent.json"
    assert run("not-a-token\n", path) == 3
    assert not path.exists()
    assert "rejected" in capsys.readouterr().err


def test_enroll_refuses_existing_config_before_contacting_server(enroll_via, config_file):
    run, sent = enroll_via
    before = config_file.read_text()
    assert run("anything\n", config_file) == 2
    assert sent == []
    assert config_file.read_text() == before


def test_enroll_requires_token_on_stdin(enroll_via, tmp_path):
    run, sent = enroll_via
    assert run("", tmp_path / "agent.json") == 2
    assert sent == []


def test_enroll_rejects_bad_server_url(tmp_path):
    assert cli.main(["agent", "enroll", "--server", "localhost:8080", "--agent-id", "a1",
                     "--config", str(tmp_path / "agent.json")]) == 2


# --- end to end: real server process, real agent process ------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for(predicate: Any, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise AssertionError("timed out")


def test_end_to_end_server_enroll_agent_job_result(tmp_path):
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SHADOWGATE_")}
    env.update({f"SHADOWGATE_{k.upper()}": v for k, v in _paths(tmp_path).items()})
    env["SHADOWGATE_API_TOKENS_JSON"] = TOKENS
    shadowgate = [sys.executable, "-m", "shadowgate.cli.main"]
    procs: list[subprocess.Popen[str]] = []

    def start(*args: str) -> subprocess.Popen[str]:
        proc = subprocess.Popen([*shadowgate, *args], cwd=tmp_path, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        procs.append(proc)
        return proc

    try:
        server = start("server", "--port", str(port))
        _wait_for(lambda: httpx.get(f"{base}/healthz").status_code == 200)

        invite = httpx.post(f"{base}/tokens", headers=ADMIN, json={"agent_id": "e2e"}).json()
        config = tmp_path / "agent.json"
        enroll = subprocess.run(
            [*shadowgate, "agent", "enroll", "--server", base, "--agent-id", "e2e",
             "--tags", "role=web", "--config", str(config)],
            input=invite["token"] + "\n", cwd=tmp_path, env=env, text=True,
            capture_output=True, timeout=30,
        )
        assert enroll.returncode == 0, enroll.stderr
        assert invite["token"] not in enroll.stdout + enroll.stderr
        assert json.loads(config.read_text())["agent_token"] not in enroll.stdout

        agent = start("agent", "run", "--config", str(config), "--poll-interval", "0.2")
        job = httpx.post(f"{base}/jobs", headers=OPERATOR,
                         json={"agent_id": "e2e", "action": "system_info"}).json()
        _wait_for(lambda: httpx.get(f"{base}/jobs", headers=OPERATOR).json()["stats"]
                  == {"done": 1})

        audit = httpx.get(f"{base}/audit?verify=true", headers=OPERATOR).json()
        assert audit["verified"] is True
        completed = [e for e in audit["entries"] if e["event"] == "job_completed"]
        assert [(e["actor"], e["target"], e["detail"]["ok"]) for e in completed] == [
            ("e2e", job["job_id"], True)
        ]

        agent.send_signal(signal.SIGTERM)
        out, _ = agent.communicate(timeout=15)
        assert agent.returncode == 0, out
        assert "stopped" in out
        server.send_signal(signal.SIGTERM)
        server.communicate(timeout=15)
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
