from __future__ import annotations

import os
import subprocess
import sys

import pytest
from conftest import TOKENS
from fastapi.testclient import TestClient

from shadowgate.config import Settings
from shadowgate.server.app import create_app


def test_t1a_invalid_json_raises(settings_factory):
    settings = settings_factory(api_tokens_json="{not json")
    with pytest.raises(ValueError):
        create_app(settings)


@pytest.mark.parametrize(
    "bad",
    [
        '["a"]',
        '{"t":"root"}',
        '{"":"admin"}',
        '{"a b":"admin"}',
        '{"a:b":"admin"}',
        '{"t": 1}',
    ],
)
def test_t1b_ill_typed_token_map_raises(settings_factory, bad):
    settings = settings_factory(api_tokens_json=bad)
    with pytest.raises(ValueError):
        create_app(settings)


def test_t1c_empty_map_requires_insecure_dev(settings_factory):
    with pytest.raises(ValueError):
        create_app(settings_factory(api_tokens_json="", insecure_dev=False))

    with pytest.warns(UserWarning):
        app = create_app(settings_factory(api_tokens_json="", insecure_dev=True))
    assert app is not None


def test_t1d_env_json_enables_rbac(monkeypatch, tmp_path):
    monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", TOKENS)
    settings = Settings(
        db_path=str(tmp_path / "sg.db"),
        data_dir=str(tmp_path / "data"),
        audit_log_path=str(tmp_path / "audit.log"),
    )
    with TestClient(create_app(settings)) as client:
        assert client.post("/tokens").status_code == 401


def test_t1e_env_alias_enables_rbac(monkeypatch, tmp_path):
    monkeypatch.setenv("SHADOWGATE_API_TOKENS", TOKENS)
    settings = Settings(
        db_path=str(tmp_path / "sg.db"),
        data_dir=str(tmp_path / "data"),
        audit_log_path=str(tmp_path / "audit.log"),
    )
    with TestClient(create_app(settings)) as client:
        assert client.post("/tokens").status_code == 401


def test_t1f_import_creates_no_files(tmp_path):
    env = dict(os.environ)
    result = subprocess.run(
        [sys.executable, "-c", "import shadowgate.server.app"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert list(tmp_path.iterdir()) == []
