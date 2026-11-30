"""Agent credential file: server URL, agent id, the secret issued at enrollment, and
optionally the CA certificate that the server's TLS certificate must chain to.

The secret never appears on a command line. Plain HTTP is allowed only to a loopback
address; a remote server must use HTTPS. ``shadowgate agent enroll`` writes this file
with mode 0600 and refuses to overwrite an existing one; ``shadowgate agent run`` refuses
a file that other users can read or write.
"""

from __future__ import annotations

import json
import os
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_CONFIG_PATH = Path("~/.config/shadowgate/agent.json")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class AgentConfigError(Exception):
    """The agent configuration is missing, malformed or unsafe."""


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    agent_id: str
    agent_token: str
    ca_pem: str | None = None  # pinned CA; None means the system trust store

    def __post_init__(self) -> None:
        for name in ("server_url", "agent_id", "agent_token"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise AgentConfigError(f"{name} must be a non-empty string")
        check_server_url(self.server_url)
        if self.ca_pem is not None:
            if urlsplit(self.server_url).scheme != "https":
                raise AgentConfigError("a CA certificate only applies to an https:// server")
            self.ssl_context()  # fail now, not on the first poll

    def ssl_context(self) -> ssl.SSLContext | bool:
        """What httpx should verify the server against."""
        if urlsplit(self.server_url).scheme != "https":
            return True  # plain HTTP to loopback: nothing to verify
        if self.ca_pem is None:
            return ssl.create_default_context()
        try:
            return ssl.create_default_context(cadata=self.ca_pem)
        except (ssl.SSLError, ValueError) as exc:
            raise AgentConfigError(f"the CA certificate is not valid PEM: {exc}") from None

    def as_dict(self) -> dict[str, str]:
        data = {"server_url": self.server_url, "agent_id": self.agent_id,
                "agent_token": self.agent_token}
        if self.ca_pem is not None:
            data["ca_pem"] = self.ca_pem
        return data


def check_server_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AgentConfigError(f"server URL must be http(s)://host[:port], got {url!r}")
    if is_plaintext_remote(url):
        raise AgentConfigError(
            f"refusing plain HTTP to {parts.hostname}: the agent credential would travel in "
            "clear text; use https:// (see `shadowgate tls init`)"
        )


def is_plaintext_remote(url: str) -> bool:
    """True when credentials would cross a network unencrypted."""
    parts = urlsplit(url)
    return parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS


def write_config(path: Path, config: AgentConfig) -> None:
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise AgentConfigError(f"{path} already exists; refusing to overwrite it") from None
    with os.fdopen(fd, "w") as f:
        json.dump(config.as_dict(), f, indent=2)
        f.write("\n")


def load_config(path: Path) -> AgentConfig:
    path = path.expanduser()
    try:
        mode = path.stat().st_mode
        text = path.read_text()
    except FileNotFoundError:
        raise AgentConfigError(
            f"{path} not found; create it with `shadowgate agent enroll`"
        ) from None
    except OSError as exc:
        raise AgentConfigError(f"cannot read {path}: {exc.strerror}") from None
    if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise AgentConfigError(
            f"{path} is accessible to other users (mode {stat.S_IMODE(mode):o}); "
            f"run `chmod 600 {path}`"
        )
    try:
        raw = json.loads(text)
    except ValueError:
        raise AgentConfigError(f"{path} is not valid JSON") from None
    required = {"server_url", "agent_id", "agent_token"}
    if not isinstance(raw, dict) or not required <= set(raw) <= required | {"ca_pem"}:
        raise AgentConfigError(
            f"{path} must contain server_url, agent_id, agent_token and optionally ca_pem"
        )
    return AgentConfig(**raw)
