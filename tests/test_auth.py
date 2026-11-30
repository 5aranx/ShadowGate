import base64
import re

import pytest
from fastapi.testclient import TestClient

from shadowgate.config import Settings
from shadowgate.server.app import create_app

TOKENS = '{"tok-admin":"admin","tok-op":"operator","tok-view":"viewer"}'


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "sg.db"),
        data_dir=str(tmp_path / "data"),
        audit_log_path=str(tmp_path / "audit.log"),
        org_key_path=str(tmp_path / "org.key"),
        ca_key_path=str(tmp_path / "ca.key"),
        ca_cert_path=str(tmp_path / "ca.crt"),
        api_tokens_json=TOKENS,
    )
    app = create_app(settings)
    with TestClient(app) as c:
        yield c


def _h(token):
    return {"Authorization": f"Bearer {token}"}


def test_viewer_can_read_not_write(client):
    r = client.get("/agents", headers=_h("tok-view"))
    assert r.status_code == 200
    r = client.post(
        "/jobs", json={"agent_id": "a", "action": "system_info"}, headers=_h("tok-view")
    )
    assert r.status_code == 403


def test_operator_runs_not_mints(client):
    r = client.post("/jobs", json={"agent_id": "a", "action": "system_info"}, headers=_h("tok-op"))
    assert r.status_code == 200
    r = client.post("/tokens", headers=_h("tok-op"))
    assert r.status_code == 403


def test_admin_mints(client):
    r = client.post("/tokens", headers=_h("tok-admin"))
    assert r.status_code == 200


def test_missing_or_bad_token_is_401(client):
    r = client.get("/agents")
    assert r.status_code == 401
    r = client.get("/agents", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_rate_limit_on_tokens(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "sg.db"),
        data_dir=str(tmp_path / "data"),
        audit_log_path=str(tmp_path / "audit.log"),
        org_key_path=str(tmp_path / "org.key"),
        ca_key_path=str(tmp_path / "ca.key"),
        ca_cert_path=str(tmp_path / "ca.crt"),
        api_tokens_json=TOKENS,
        rate_limit_per_minute=2,
    )
    app = create_app(settings)
    with TestClient(app) as c:
        assert c.post("/tokens", headers=_h("tok-admin")).status_code == 200
        assert c.post("/tokens", headers=_h("tok-admin")).status_code == 200
        r = c.post("/tokens", headers=_h("tok-admin"))
        assert r.status_code == 429


_PUBLIC = {"/healthz", "/", "/enroll"}
_DOCS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
_EXPECTED_PROTECTED = {
    "/agents",
    "/jobs",
    "/runs/{run_id}",
    "/audit",
    "/ui",
    "/ui/agents",
    "/ui/jobs",
    "/ui/runs",
    "/tokens",
    "/runbooks",
    "/runs",
}


def _iter_routes(routes):
    for route in routes:
        original = getattr(route, "original_router", None)
        if original is not None:
            yield from _iter_routes(original.routes)
        else:
            yield route


def test_t3a_route_inventory_requires_auth(rbac_client):
    app = rbac_client.app
    checked = 0
    checked_paths: set[str] = set()
    for route in _iter_routes(app.routes):
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None)
        if not path or not methods:
            continue
        if path in _PUBLIC or path.startswith("/agent/") or path in _DOCS:
            continue
        url = re.sub(r"{[^}]+}", "x", path)
        for method in methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            resp = rbac_client.request(method, url)
            assert resp.status_code == 401, f"{method} {path} -> {resp.status_code}"
            checked += 1
        checked_paths.add(path)
    assert checked > 0
    assert checked_paths >= _EXPECTED_PROTECTED, _EXPECTED_PROTECTED - checked_paths


def test_t3b_role_boundaries(rbac_client, view_h, op_h):
    for path in ("/agents", "/jobs", "/audit", "/ui", "/ui/agents", "/ui/jobs", "/ui/runs"):
        assert rbac_client.get(path, headers=view_h).status_code == 200
    assert rbac_client.get("/runs/x", headers=view_h).status_code in (200, 404)

    assert rbac_client.post(
        "/jobs", json={"agent_id": "a1", "action": "system_info"}, headers=view_h
    ).status_code == 403
    assert rbac_client.post("/runbooks", json={}, headers=view_h).status_code == 403
    assert rbac_client.post("/tokens", headers=view_h).status_code == 403

    assert rbac_client.post("/tokens", headers=op_h).status_code == 403
    assert rbac_client.post("/runbooks", json={}, headers=op_h).status_code == 403


def test_t3c_dashboard_basic_auth(rbac_client):
    anon = rbac_client.get("/ui")
    assert anon.status_code == 401
    assert "Basic" in anon.headers.get("WWW-Authenticate", "")

    cred = base64.b64encode(b":tok-view").decode()
    resp = rbac_client.get("/ui", headers={"Authorization": f"Basic {cred}"})
    assert resp.status_code == 200


def test_t3d_docs_disabled(rbac_client):
    assert rbac_client.get("/docs").status_code == 404
    assert rbac_client.get("/openapi.json").status_code == 404
