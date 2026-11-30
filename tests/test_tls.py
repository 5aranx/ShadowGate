"""T14: built-in TLS (`shadowgate tls init`, `server --tls-cert/--tls-key`, agent CA pinning)."""

from __future__ import annotations

import ipaddress
import json
import os
import signal
import ssl
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import TOKENS, _paths
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_cli import _free_port, _wait_for

from shadowgate.agent.config import AgentConfig, AgentConfigError, load_config, write_config
from shadowgate.agent.poll import AgentTLSError, Poller
from shadowgate.cli import main as cli

ADMIN = {"Authorization": "Bearer tok-admin"}
OPERATOR = {"Authorization": "Bearer tok-op"}


def _init(directory: Path, *hostnames: str) -> Path:
    args = ["tls", "init", "--dir", str(directory)]
    for name in hostnames:
        args += ["--hostname", name]
    assert cli.main(args) == 0
    return directory


# --- tls init -------------------------------------------------------------------------


def test_tls_init_creates_a_ca_and_a_server_certificate(tmp_path, capsys):
    tls = _init(tmp_path / "tls", "gw.example", "10.0.0.5")
    out = capsys.readouterr().out
    assert "--ca-file" in out and "--tls-cert" in out
    for name in ("ca.key", "server.key"):
        assert stat.S_IMODE((tls / name).stat().st_mode) == 0o600, name

    ca = x509.load_pem_x509_certificate((tls / "ca.crt").read_bytes())
    server = x509.load_pem_x509_certificate((tls / "server.crt").read_bytes())
    san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["gw.example", "localhost"]
    assert san.get_values_for_type(x509.IPAddress) == [
        ipaddress.ip_address("10.0.0.5"), ipaddress.ip_address("127.0.0.1")
    ]
    assert server.issuer == ca.subject
    ca_key = ca.public_key()
    assert isinstance(ca_key, ec.EllipticCurvePublicKey)
    ca_key.verify(server.signature, server.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


def test_tls_init_never_overwrites(tmp_path, capsys):
    tls = _init(tmp_path / "tls")
    before = (tls / "ca.key").read_bytes()
    assert cli.main(["tls", "init", "--dir", str(tls)]) == 2
    assert "refusing to overwrite" in capsys.readouterr().err
    assert (tls / "ca.key").read_bytes() == before


# --- server ---------------------------------------------------------------------------


@pytest.fixture
def fake_uvicorn(monkeypatch, tmp_path):
    import uvicorn

    for key, value in _paths(tmp_path).items():
        monkeypatch.setenv(f"SHADOWGATE_{key.upper()}", value)
    monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", TOKENS)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    return calls


def test_server_refuses_remote_bind_without_tls(fake_uvicorn, capsys):
    assert cli.main(["server", "--host", "0.0.0.0"]) == 2
    assert fake_uvicorn == []
    assert "without TLS" in capsys.readouterr().err


def test_server_serves_https_with_tls_files(fake_uvicorn, tmp_path):
    tls = _init(tmp_path / "tls")
    assert cli.main(["server", "--host", "0.0.0.0", "--tls-cert", str(tls / "server.crt"),
                     "--tls-key", str(tls / "server.key")]) == 0
    assert fake_uvicorn[0]["ssl_certfile"] == str(tls / "server.crt")
    assert fake_uvicorn[0]["ssl_keyfile"] == str(tls / "server.key")


def test_server_reads_tls_files_from_settings(fake_uvicorn, tmp_path, monkeypatch):
    tls = _init(tmp_path / "tls")
    monkeypatch.setenv("SHADOWGATE_TLS_CERT_PATH", str(tls / "server.crt"))
    monkeypatch.setenv("SHADOWGATE_TLS_KEY_PATH", str(tls / "server.key"))
    assert cli.main(["server"]) == 0
    assert fake_uvicorn[0]["ssl_certfile"] == str(tls / "server.crt")


def test_server_rejects_unusable_tls_files(fake_uvicorn, tmp_path, capsys):
    tls = _init(tmp_path / "tls")
    other = _init(tmp_path / "other")
    cert, key = str(tls / "server.crt"), str(tls / "server.key")
    cases = [
        (["--tls-cert", cert], "both"),
        (["--tls-cert", cert, "--tls-key", str(tmp_path / "missing.key")], "not found"),
        (["--tls-cert", cert, "--tls-key", str(other / "server.key")], "cannot load"),
    ]
    for extra, message in cases:
        assert cli.main(["server", *extra]) == 2, extra
        assert message in capsys.readouterr().err, extra
    os.chmod(key, 0o644)
    assert cli.main(["server", "--tls-cert", cert, "--tls-key", key]) == 2
    assert "other users" in capsys.readouterr().err
    assert fake_uvicorn == []


# --- agent config and enroll ----------------------------------------------------------


def test_plain_http_is_refused_for_remote_servers():
    with pytest.raises(AgentConfigError, match="plain HTTP"):
        AgentConfig("http://gw.example:8080", "a1", "t")
    for url in ("http://127.0.0.1:8080", "http://localhost", "https://gw.example"):
        AgentConfig(url, "a1", "t")


def test_pinned_ca_round_trips_and_is_validated(tmp_path):
    tls = _init(tmp_path / "tls")
    ca_pem = (tls / "ca.crt").read_text()
    path = tmp_path / "agent.json"
    write_config(path, AgentConfig("https://gw.example", "a1", "t", ca_pem))
    assert load_config(path).ca_pem == ca_pem
    assert isinstance(load_config(path).ssl_context(), ssl.SSLContext)
    with pytest.raises(AgentConfigError, match="https"):
        AgentConfig("http://127.0.0.1", "a1", "t", ca_pem)
    with pytest.raises(AgentConfigError, match="PEM"):
        AgentConfig("https://gw.example", "a1", "t", "not a certificate")


@pytest.mark.parametrize(
    ("server", "ca", "message"),
    [
        ("http://gw.example:8080", None, "plain HTTP"),
        ("http://127.0.0.1:8080", "ca.crt", "only applies to an https"),
        ("https://gw.example", "missing.crt", "cannot read"),
    ],
)
def test_enroll_rejects_insecure_or_bad_tls_settings(tmp_path, capsys, server, ca, message):
    _init(tmp_path)
    args = ["agent", "enroll", "--server", server, "--agent-id", "a1",
            "--config", str(tmp_path / "agent.json")]
    if ca:
        args += ["--ca-file", str(tmp_path / ca)]
    assert cli.main(args) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "agent.json").exists()


def test_poller_stops_on_certificate_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        error = ssl.SSLCertVerificationError("certificate verify failed")
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]", request=request) from error

    poller = Poller(None, "https://server", agent_token="t", poll_interval=0)  # type: ignore[arg-type]
    poller.make_client = lambda transport=None: httpx.Client(  # type: ignore[method-assign]
        transport=httpx.MockTransport(handler))
    with pytest.raises(AgentTLSError):
        poller.run()


# --- end to end over HTTPS ------------------------------------------------------------


def test_end_to_end_over_https(tmp_path):
    tls = _init(tmp_path / "tls")
    wrong = _init(tmp_path / "wrong")
    port = _free_port()
    base = f"https://127.0.0.1:{port}"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SHADOWGATE_")}
    env.update({f"SHADOWGATE_{k.upper()}": v for k, v in _paths(tmp_path).items()})
    env["SHADOWGATE_API_TOKENS_JSON"] = TOKENS
    shadowgate = [sys.executable, "-m", "shadowgate.cli.main"]
    ca = ssl.create_default_context(cafile=str(tls / "ca.crt"))
    procs: list[subprocess.Popen[str]] = []

    def start(*args: str) -> subprocess.Popen[str]:
        proc = subprocess.Popen([*shadowgate, *args], cwd=tmp_path, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        procs.append(proc)
        return proc

    def enroll(agent_id: str, ca_file: Path, config: Path) -> subprocess.CompletedProcess[str]:
        invite = httpx.post(f"{base}/tokens", headers=ADMIN, verify=ca).json()["token"]
        return subprocess.run(
            [*shadowgate, "agent", "enroll", "--server", base, "--agent-id", agent_id,
             "--ca-file", str(ca_file), "--config", str(config)],
            input=invite + "\n", cwd=tmp_path, env=env, text=True,
            capture_output=True, timeout=30,
        )

    try:
        server = start("server", "--port", str(port), "--tls-cert", str(tls / "server.crt"),
                       "--tls-key", str(tls / "server.key"))
        _wait_for(lambda: httpx.get(f"{base}/healthz", verify=ca).status_code == 200)
        with pytest.raises(httpx.TransportError):  # plain HTTP is not served
            httpx.get(f"http://127.0.0.1:{port}/healthz")

        # an agent pinned to the wrong CA refuses the server and saves nothing
        rejected = enroll("bad", wrong / "ca.crt", tmp_path / "bad.json")
        assert rejected.returncode == 1 and "CERTIFICATE_VERIFY_FAILED" in rejected.stderr
        assert not (tmp_path / "bad.json").exists()

        config = tmp_path / "agent.json"
        enrolled = enroll("e2e", tls / "ca.crt", config)
        assert enrolled.returncode == 0, enrolled.stderr
        assert json.loads(config.read_text())["ca_pem"] == (tls / "ca.crt").read_text()

        agent = start("agent", "run", "--config", str(config), "--poll-interval", "0.2")
        httpx.post(f"{base}/jobs", headers=OPERATOR, verify=ca,
                   json={"agent_id": "e2e", "action": "system_info"})
        _wait_for(lambda: httpx.get(f"{base}/jobs", headers=OPERATOR, verify=ca)
                  .json()["stats"] == {"done": 1})
        agent.send_signal(signal.SIGTERM)
        out, _ = agent.communicate(timeout=15)
        assert agent.returncode == 0, out

        # the same credential pinned to the wrong CA stops with a clear error
        tampered = load_config(config)
        bad_config = tmp_path / "wrong-ca.json"
        write_config(bad_config, AgentConfig(tampered.server_url, tampered.agent_id,
                                             tampered.agent_token,
                                             (wrong / "ca.crt").read_text()))
        stopped = subprocess.run(
            [*shadowgate, "agent", "run", "--config", str(bad_config), "--poll-interval", "0.1"],
            cwd=tmp_path, env=env, text=True, capture_output=True, timeout=30,
        )
        assert stopped.returncode == 2 and "failed verification" in stopped.stderr

        server.send_signal(signal.SIGTERM)
        server.communicate(timeout=15)
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
