"""Regression tests for operator-token configuration precedence (Blocker 3 / V2, V3).

Precedence, highest first:
  explicit ``Settings(...)`` arguments
  > shell environment (``SHADOWGATE_API_TOKENS_JSON``, then legacy ``SHADOWGATE_API_TOKENS``)
  > ``.env`` in the working directory
  > ``run.sh`` development defaults (only when nothing above is configured).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from shadowgate.config import Settings
from shadowgate.server.app import create_app

REPO = Path(__file__).resolve().parent.parent
DEV_TOKENS = '{"admin-token":"admin","op-token":"operator","view-token":"viewer"}'
SHELL_JSON = '{"shell-json-token":"admin"}'
SHELL_LEGACY = '{"shell-legacy-token":"admin"}'
DOTENV_JSON = '{"dotenv-json-token":"admin"}'
DOTENV_LEGACY = '{"dotenv-legacy-token":"admin"}'
UNSET = "<unset>"


# --- Settings source precedence (pydantic-settings) --------------------------------


def test_json_name_wins_over_legacy_name(monkeypatch):
    monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", SHELL_JSON)
    monkeypatch.setenv("SHADOWGATE_API_TOKENS", SHELL_LEGACY)
    assert Settings().api_tokens_json == SHELL_JSON


def test_dotenv_is_read_when_environment_is_empty(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n")
    assert Settings().api_tokens_json == DOTENV_JSON


def test_dotenv_legacy_name_is_read(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"SHADOWGATE_API_TOKENS='{DOTENV_LEGACY}'\n")
    assert Settings().api_tokens_json == DOTENV_LEGACY


def test_environment_wins_over_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n")
    monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", SHELL_JSON)
    assert Settings().api_tokens_json == SHELL_JSON


def test_explicit_argument_wins_over_environment_and_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n")
    monkeypatch.setenv("SHADOWGATE_API_TOKENS_JSON", SHELL_JSON)
    assert Settings(api_tokens_json="").api_tokens_json == ""


# --- run.sh launcher (real script, stubbed `uv`; nothing is installed or started) ---


def _run_launcher(
    tmp_path: Path, env_extra: dict[str, str], dotenv: str | None, *args: str
) -> tuple[list[dict[str, str]], Path]:
    project = tmp_path / "project"
    project.mkdir()
    shutil.copy2(REPO / "run.sh", project / "run.sh")
    if dotenv is not None:
        (project / ".env").write_text(dotenv)

    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    log = tmp_path / "uv-calls.log"
    stub = stub_dir / "uv"
    stub.write_text(
        "#!/bin/sh\n"
        f'{{ echo "ARGS=$*"; echo "JSON=${{SHADOWGATE_API_TOKENS_JSON-{UNSET}}}"; '
        f'echo "LEGACY=${{SHADOWGATE_API_TOKENS-{UNSET}}}"; echo "--"; }} >> "{log}"\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SHADOWGATE_")}
    env["PATH"] = f"{stub_dir}{os.pathsep}{env.get('PATH', '')}"
    env.update(env_extra)
    result = subprocess.run(
        ["bash", str(project / "run.sh"), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr

    calls: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in log.read_text().splitlines():
        if line == "--":
            calls.append(current)
            current = {}
        else:
            key, _, value = line.partition("=")
            current[key] = value
    return calls, project


def _effective_tokens(
    monkeypatch: pytest.MonkeyPatch, project: Path, server_call: dict[str, str]
) -> str:
    """Resolve Settings the way the launched server would: its env plus ./.env."""
    monkeypatch.chdir(project)
    for name, key in (("SHADOWGATE_API_TOKENS_JSON", "JSON"), ("SHADOWGATE_API_TOKENS", "LEGACY")):
        if server_call[key] == UNSET:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, server_call[key])
    return Settings().api_tokens_json


@pytest.mark.parametrize(
    ("env_extra", "dotenv", "exported_json", "effective"),
    [
        pytest.param({}, None, DEV_TOKENS, DEV_TOKENS, id="nothing-configured-uses-dev-defaults"),
        pytest.param(
            {},
            f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n",
            UNSET,
            DOTENV_JSON,
            id="dotenv-json-not-overridden",
        ),
        pytest.param(
            {},
            f"export SHADOWGATE_API_TOKENS='{DOTENV_LEGACY}'\n",
            UNSET,
            DOTENV_LEGACY,
            id="dotenv-legacy-not-overridden",
        ),
        pytest.param(
            {"SHADOWGATE_API_TOKENS_JSON": SHELL_JSON},
            f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n",
            SHELL_JSON,
            SHELL_JSON,
            id="shell-wins-over-dotenv",
        ),
        pytest.param(
            {"shadowgate_api_tokens_json": SHELL_JSON},
            None,
            UNSET,
            SHELL_JSON,
            id="shell-lowercase-name-respected",
        ),
        pytest.param(
            {},
            f"shadowgate_api_tokens_json = '{DOTENV_JSON}'  # comment\n",
            UNSET,
            DOTENV_JSON,
            id="dotenv-lowercase-spaced-not-overridden",
        ),
        pytest.param(
            {},
            f"# SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n  #export SHADOWGATE_API_TOKENS=x\n",
            DEV_TOKENS,
            DEV_TOKENS,
            id="dotenv-commented-out-uses-dev-defaults",
        ),
        pytest.param(
            {"SHADOWGATE_API_TOKENS": SHELL_LEGACY},
            None,
            None,  # whether run.sh copies the legacy name is an implementation detail
            SHELL_LEGACY,
            id="shell-legacy-name-respected",
        ),
    ],
)
def test_launcher_token_precedence(
    monkeypatch, tmp_path, env_extra, dotenv, exported_json, effective
):
    calls, project = _run_launcher(tmp_path, env_extra, dotenv)
    server_call = calls[-1]
    for name, value in env_extra.items():  # inherited by the server process unchanged
        monkeypatch.setenv(name, value)
    assert server_call["ARGS"] == "run shadowgate server --host 127.0.0.1 --port 8080"
    if exported_json is not None:
        assert server_call["JSON"] == exported_json
    assert _effective_tokens(monkeypatch, project, server_call) == effective


def test_launcher_respects_explicit_empty_tokens_and_server_fails_closed(monkeypatch, tmp_path):
    calls, project = _run_launcher(tmp_path, {"SHADOWGATE_API_TOKENS_JSON": ""}, None)
    assert calls[-1]["JSON"] == ""
    settings = Settings(
        db_path=str(tmp_path / "sg.db"),
        data_dir=str(tmp_path / "data"),
        audit_log_path=str(tmp_path / "audit.log"),
        api_tokens_json=_effective_tokens(monkeypatch, project, calls[-1]),
    )
    with pytest.raises(ValueError):
        create_app(settings)


def test_launcher_check_mode_exports_no_tokens(tmp_path):
    calls, _ = _run_launcher(tmp_path, {}, None, "--check")
    assert [c["ARGS"] for c in calls] == [
        "sync --extra dev",
        "run ruff check src tests",
        "run mypy",
        "run pytest -q",
    ]
    assert all(c["JSON"] == UNSET and c["LEGACY"] == UNSET for c in calls)


# --- the suite itself must not depend on the caller's configuration ---------------


def test_suite_is_isolated_from_caller_token_configuration(tmp_path):
    """The six tests that failed under `run.sh --check` must pass with tokens configured."""
    (tmp_path / ".env").write_text(f"SHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n")
    env = dict(os.environ)
    env["SHADOWGATE_API_TOKENS_JSON"] = DEV_TOKENS
    env["SHADOWGATE_API_TOKENS"] = DEV_TOKENS
    targets = [
        f"{REPO}/tests/test_server.py",
        f"{REPO}/tests/test_runs.py",
        f"{REPO}/tests/test_agent_auth.py::test_t2f_legacy_db_migration_and_reclaim",
    ]
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *targets],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout[-2000:]
    assert " passed" in result.stdout and " failed" not in result.stdout


# --- N1: a shared .env may hold other programs' keys ---------------------------------


@pytest.mark.parametrize(
    "line",
    ["OTHER_APP_KEY=1", "OLD_SHADOWGATE_API_TOKENS=x", "DATABASE_URL=postgres://x"],
)
def test_dotenv_keys_of_other_programs_are_ignored(monkeypatch, tmp_path, line):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"{line}\nSHADOWGATE_API_TOKENS_JSON='{DOTENV_JSON}'\n")
    assert Settings().api_tokens_json == DOTENV_JSON


@pytest.mark.parametrize("line", ["SHADOWGATE_TYPO_PORT=1", "SHADOWGATE_API_TOKENS_OLD=x"])
def test_dotenv_unknown_shadowgate_key_is_still_rejected(monkeypatch, tmp_path, line):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"{line}\n")
    with pytest.raises(ValidationError, match=r"extra_forbidden|Extra inputs"):
        Settings()


def test_server_reports_invalid_setting_without_traceback(monkeypatch, tmp_path, capsys):
    from shadowgate.cli import main as cli

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("SHADOWGATE_TYPO_PORT=1\n")
    assert cli.main(["server"]) == 2
    assert "invalid setting shadowgate_typo_port" in capsys.readouterr().err
