from __future__ import annotations

import hashlib
import os
import sqlite3
from collections import namedtuple
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shadowgate.config import Settings, get_settings
from shadowgate.server.app import create_app

TOKENS = '{"tok-admin":"admin","tok-op":"operator","tok-view":"viewer"}'
AGENT_HEADER = "X-ShadowGate-Agent-Token"

EnrollResult = namedtuple("EnrollResult", "agent_token token status_code")


@pytest.fixture(autouse=True)
def _isolate_settings_sources(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """Keep every test independent of the caller's configuration.

    ``Settings`` reads ``SHADOWGATE_*`` environment variables and a ``.env`` file in the
    working directory. Without this fixture, a developer shell (or ``run.sh``) that
    exports operator tokens silently switches open-mode tests to RBAC mode.
    """
    for name in list(os.environ):
        if name.upper().startswith("SHADOWGATE_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _paths(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "db_path": str(tmp_path / "sg.db"),
        "data_dir": str(tmp_path / "data"),
        "audit_log_path": str(tmp_path / "audit.log"),
        "org_key_path": str(tmp_path / "org.key"),
        "ca_key_path": str(tmp_path / "ca.key"),
        "ca_cert_path": str(tmp_path / "ca.crt"),
    }
    base.update(overrides)
    return base


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def fetchall(path: str | Path, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


@pytest.fixture
def settings_factory(tmp_path: Path) -> Callable[..., Settings]:
    def make(**overrides: Any) -> Settings:
        return Settings(**_paths(tmp_path, **overrides))

    return make


@pytest.fixture
def open_client(tmp_path: Path) -> Any:
    settings = Settings(**_paths(tmp_path, insecure_dev=True, api_tokens_json=""))
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.fixture
def rbac_client(tmp_path: Path) -> Any:
    settings = Settings(**_paths(tmp_path, api_tokens_json=TOKENS))
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.fixture
def admin_h() -> dict[str, str]:
    return {"Authorization": "Bearer tok-admin"}


@pytest.fixture
def op_h() -> dict[str, str]:
    return {"Authorization": "Bearer tok-op"}


@pytest.fixture
def view_h() -> dict[str, str]:
    return {"Authorization": "Bearer tok-view"}


@pytest.fixture
def agent_h() -> Callable[[str], dict[str, str]]:
    def make(token: str) -> dict[str, str]:
        return {AGENT_HEADER: token}

    return make


@pytest.fixture
def mint() -> Callable[..., str]:
    def make(client: Any, admin_header: dict[str, str], agent_id: str | None = None) -> str:
        body = {"agent_id": agent_id} if agent_id is not None else None
        resp = client.post("/tokens", headers=admin_header, json=body)
        assert resp.status_code == 200, resp.text
        return resp.json()["token"]

    return make


@pytest.fixture
def enroll() -> Callable[..., EnrollResult]:
    def make(
        client: Any,
        admin_header: dict[str, str],
        agent_id: str,
        tags: str = "",
        token: str | None = None,
    ) -> EnrollResult:
        if token is None:
            resp = client.post("/tokens", headers=admin_header)
            assert resp.status_code == 200, resp.text
            token = resp.json()["token"]
        resp = client.post(
            "/enroll", json={"agent_id": agent_id, "token": token, "tags": tags}
        )
        agent_token = resp.json().get("agent_token") if resp.status_code == 200 else None
        return EnrollResult(agent_token=agent_token, token=token, status_code=resp.status_code)

    return make
