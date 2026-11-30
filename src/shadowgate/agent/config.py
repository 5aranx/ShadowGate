"""Agent credential file: server URL, agent id and the secret issued at enrollment.

The secret never appears on a command line. ``shadowgate agent enroll`` writes this file
with mode 0600 and refuses to overwrite an existing one; ``shadowgate agent run`` refuses
a file that other users can read or write.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass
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

    def __post_init__(self) -> None:
        for name in ("server_url", "agent_id", "agent_token"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise AgentConfigError(f"{name} must be a non-empty string")
        check_server_url(self.server_url)


def check_server_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AgentConfigError(f"server URL must be http(s)://host[:port], got {url!r}")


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
        json.dump(asdict(config), f, indent=2)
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
    if not isinstance(raw, dict) or set(raw) != {"server_url", "agent_id", "agent_token"}:
        raise AgentConfigError(f"{path} must contain exactly server_url, agent_id, agent_token")
    return AgentConfig(**raw)
