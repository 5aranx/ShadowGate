"""``shadowgate`` command line.

    shadowgate server [--host H] [--port P] [--tls-cert F --tls-key F] [--allow-plaintext]
    shadowgate tls init [--dir D] [--hostname H ...]
    shadowgate agent enroll --server URL --agent-id ID [--tags T] [--ca-file F] [--config PATH]
    shadowgate agent run [--config PATH] [--poll-interval S]
    shadowgate plugin list

Exit codes: 0 success, 1 runtime failure, 2 usage or configuration error,
3 credential rejected by the server.
"""

from __future__ import annotations

import argparse
import getpass
import os
import signal
import ssl
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from types import FrameType

import httpx

from shadowgate.agent.config import (
    DEFAULT_CONFIG_PATH,
    LOOPBACK_HOSTS,
    AgentConfig,
    AgentConfigError,
    check_server_url,
    load_config,
    write_config,
)
from shadowgate.plugins.base import Registry
from shadowgate.plugins.loader import load_builtins
from shadowgate.version import __version__

EXIT_OK, EXIT_FAILURE, EXIT_CONFIG, EXIT_AUTH = 0, 1, 2, 3


def _err(message: str) -> None:
    print(f"shadowgate: {message}", file=sys.stderr)


def _registry() -> Registry:
    registry = Registry()
    load_builtins(registry)  # builtins only: third-party plugins wait for verification (T13)
    return registry


# --- server ---------------------------------------------------------------------------


def cmd_server(args: argparse.Namespace) -> int:
    import uvicorn
    from pydantic import ValidationError

    from shadowgate.config import get_settings
    from shadowgate.server.app import create_app

    try:
        settings = get_settings()
    except ValidationError as exc:
        for error in exc.errors():
            name = ".".join(str(part) for part in error["loc"]) or "settings"
            _err(f"invalid setting {name}: {error['msg']}")
        return EXIT_CONFIG
    host = args.host or settings.host
    port = args.port if args.port is not None else settings.port
    cert = args.tls_cert or settings.tls_cert_path
    key = args.tls_key or settings.tls_key_path
    tls_error = _check_tls_files(cert, key)
    if tls_error:
        _err(f"refusing to start: {tls_error}")
        return EXIT_CONFIG
    if not cert and host not in LOOPBACK_HOSTS:
        if not args.allow_plaintext:
            _err(f"refusing to listen on {host} without TLS: tokens would travel in clear text")
            _err("pass --tls-cert/--tls-key (see `shadowgate tls init`), or --allow-plaintext "
                 "if a TLS proxy on a trusted network terminates connections for you")
            return EXIT_CONFIG
        _err(f"warning: listening on {host} without TLS; tokens travel in clear text")
    try:
        app = create_app(settings)
    except ValueError as exc:
        _err(f"refusing to start: {exc}")
        _err("set SHADOWGATE_API_TOKENS_JSON (see README, Configuration)")
        return EXIT_CONFIG
    if cert:
        uvicorn.run(app, host=host, port=port, ssl_certfile=cert, ssl_keyfile=key)
    else:
        uvicorn.run(app, host=host, port=port)
    return EXIT_OK


def _check_tls_files(cert: str, key: str) -> str | None:
    """Return why the certificate and key can't be used, or None."""
    if not cert and not key:
        return None
    if not (cert and key):
        return "give both --tls-cert and --tls-key"
    for path in (cert, key):
        if not Path(path).is_file():
            return f"{path} not found"
    mode = Path(key).stat().st_mode
    if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
        return f"{key} is accessible to other users (mode {stat.S_IMODE(mode):o}); chmod 600 it"
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(cert, key)
    except (ssl.SSLError, OSError) as exc:
        return f"cannot load {cert} with {key}: {exc}"
    return None


# --- tls ------------------------------------------------------------------------------


def cmd_tls_init(args: argparse.Namespace) -> int:
    from shadowgate.crypto.tls import DEFAULT_HOSTNAMES, init_tls

    try:
        files = init_tls(Path(args.dir).expanduser(), args.hostname or [])
    except FileExistsError as exc:
        _err(str(exc))
        return EXIT_CONFIG
    names = ", ".join(dict.fromkeys([*(args.hostname or []), *DEFAULT_HOSTNAMES]))
    print(f"server certificate for: {names}")
    print(f"  server: --tls-cert {files.server_cert} --tls-key {files.server_key}")
    print(f"  agents: --ca-file {files.ca_cert}")
    print(f"keep {files.ca_key} private (mode 600); it can issue certificates agents trust")
    return EXIT_OK


# --- agent ----------------------------------------------------------------------------


def _read_enrollment_token() -> str:
    if sys.stdin.isatty():
        return getpass.getpass("enrollment token: ").strip()
    return sys.stdin.readline().strip()


def cmd_agent_enroll(args: argparse.Namespace) -> int:
    config_path = Path(args.config).expanduser()
    try:
        check_server_url(args.server)
    except AgentConfigError as exc:
        _err(str(exc))
        return EXIT_CONFIG
    if config_path.exists():
        _err(f"{config_path} already exists; refusing to overwrite it")
        return EXIT_CONFIG
    ca_pem: str | None = None
    if args.ca_file:
        try:
            ca_pem = Path(args.ca_file).expanduser().read_text()
            verify = AgentConfig(args.server, args.agent_id, "-", ca_pem).ssl_context()
        except OSError as exc:
            _err(f"cannot read {args.ca_file}: {exc.strerror}")
            return EXIT_CONFIG
        except AgentConfigError as exc:
            _err(str(exc))
            return EXIT_CONFIG
    else:
        verify = AgentConfig(args.server, args.agent_id, "-").ssl_context()
    token = _read_enrollment_token()
    if not token:
        _err("no enrollment token on stdin")
        return EXIT_CONFIG

    url = args.server.rstrip("/") + "/enroll"
    try:
        response = httpx.post(
            url, json={"agent_id": args.agent_id, "token": token, "tags": args.tags},
            timeout=15, verify=verify,
        )
    except httpx.HTTPError as exc:
        _err(f"cannot reach {url}: {exc}")
        return EXIT_FAILURE
    if response.status_code in (401, 403):
        _err("enrollment rejected: the token is invalid, expired, used, or bound to another id")
        return EXIT_AUTH
    if response.status_code == 409:
        _err(f"agent id {args.agent_id!r} is already enrolled")
        return EXIT_AUTH
    if response.status_code != 200:
        _err(f"enrollment failed: HTTP {response.status_code}")
        return EXIT_FAILURE
    try:
        secret = response.json()["agent_token"]
        config = AgentConfig(server_url=args.server, agent_id=args.agent_id,
                             agent_token=secret, ca_pem=ca_pem)
        write_config(config_path, config)
    except (ValueError, KeyError, TypeError, AgentConfigError) as exc:
        _err(f"enrolled, but the credential could not be saved: {exc}")
        return EXIT_FAILURE
    print(f"enrolled {args.agent_id}; credential saved to {config_path} (mode 600)")
    return EXIT_OK


def _stop_on_sigterm(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def cmd_agent_run(args: argparse.Namespace) -> int:
    from shadowgate.agent.executor import Executor
    from shadowgate.agent.poll import AgentAuthError, AgentTLSError, Poller

    try:
        config = load_config(Path(args.config))
    except AgentConfigError as exc:
        _err(str(exc))
        return EXIT_CONFIG
    if args.poll_interval <= 0:
        _err("--poll-interval must be positive")
        return EXIT_CONFIG

    poller = Poller(
        Executor(_registry(), agent_id=config.agent_id),
        config.server_url,
        agent_token=config.agent_token,
        poll_interval=args.poll_interval,
        verify=config.ssl_context(),
    )
    previous = signal.signal(signal.SIGTERM, _stop_on_sigterm)
    print(f"agent {config.agent_id} polling {config.server_url}", flush=True)
    try:
        poller.run()
    except AgentAuthError as exc:
        _err(f"stopping: {exc}; re-enroll this agent")
        return EXIT_AUTH
    except AgentTLSError as exc:
        _err(f"stopping: the server's TLS certificate failed verification: {exc}")
        return EXIT_CONFIG
    except KeyboardInterrupt:
        print(f"agent {config.agent_id} stopped", flush=True)
        return EXIT_OK
    finally:
        signal.signal(signal.SIGTERM, previous)
    return EXIT_OK  # pragma: no cover - Poller.run only returns by raising


# --- plugin ---------------------------------------------------------------------------


def cmd_plugin_list(args: argparse.Namespace) -> int:
    for name in _registry().names():
        print(name)
    return EXIT_OK


# --- parser ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadowgate")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True,
                                metavar="{server,tls,agent,plugin}")

    server = sub.add_parser("server", help="run the control server")
    server.add_argument("--host", help="bind address (default: settings, 127.0.0.1)")
    server.add_argument("--port", type=int, help="port (default: settings, 8080)")
    server.add_argument("--tls-cert", help="PEM certificate (chain) to serve HTTPS with")
    server.add_argument("--tls-key", help="PEM private key for --tls-cert (mode 600)")
    server.add_argument("--allow-plaintext", action="store_true",
                        help="allow a non-loopback bind without TLS (behind a TLS proxy only)")
    server.set_defaults(func=cmd_server)

    tls = sub.add_parser("tls", help="create TLS certificates")
    tls_sub = tls.add_subparsers(dest="tls_cmd", required=True, metavar="{init}")
    tls_init = tls_sub.add_parser("init", help="create a private CA and a server certificate")
    tls_init.add_argument("--dir", default=".shadowgate/tls", help="output directory")
    tls_init.add_argument("--hostname", action="append",
                          help="name or IP agents use to reach the server (repeatable); "
                               "localhost and 127.0.0.1 are always included")
    tls_init.set_defaults(func=cmd_tls_init)

    agent = sub.add_parser("agent", help="enroll or run an agent")
    agent_sub = agent.add_subparsers(dest="agent_cmd", required=True, metavar="{enroll,run}")
    config_help = f"agent credential file (default: {DEFAULT_CONFIG_PATH})"

    enroll = agent_sub.add_parser(
        "enroll",
        help="enroll with a one-time token read from stdin and save the credential",
    )
    enroll.add_argument("--server", required=True,
                        help="server URL, e.g. https://gw.example:8443 (http only to loopback)")
    enroll.add_argument("--ca-file", help="CA certificate to pin for an https server "
                        "(default: the system trust store)")
    enroll.add_argument("--agent-id", required=True)
    enroll.add_argument("--tags", default="", help="comma-separated tags, e.g. role=web")
    enroll.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help=config_help)
    enroll.set_defaults(func=cmd_agent_enroll)

    run = agent_sub.add_parser("run", help="poll the server and run jobs until stopped")
    run.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help=config_help)
    run.add_argument("--poll-interval", type=float, default=1.0, help="seconds between polls")
    run.set_defaults(func=cmd_agent_run)

    plugin = sub.add_parser("plugin", help="inspect actions")
    plugin_sub = plugin.add_subparsers(dest="plugin_cmd", required=True, metavar="{list}")
    plugin_sub.add_parser("list", help="list the actions this agent can run").set_defaults(
        func=cmd_plugin_list
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
