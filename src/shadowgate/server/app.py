from __future__ import annotations

import base64
import json
import time
import warnings
from collections import defaultdict
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from shadowgate.config import Settings, get_settings
from shadowgate.server.audit import AuditLog
from shadowgate.server.queue import CompletionOutcome
from shadowgate.server.store import EnrollOutcome, Store


class EnrollRequest(BaseModel):
    agent_id: str = Field(min_length=1)
    token: str
    tags: str = ""


class MintRequest(BaseModel):
    agent_id: str | None = Field(default=None, min_length=1)


class ResultRequest(BaseModel):
    job_id: str
    ok: bool
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class JobRequest(BaseModel):
    agent_id: str
    action: str
    params: dict[str, Any] = Field(default_factory=dict)


class RunRequest(BaseModel):
    runbook: str


def _parse_token_roles(settings: Settings) -> dict[str, str]:
    try:
        roles = json.loads(settings.api_tokens_json.strip() or "{}")
    except ValueError:
        raise ValueError("invalid operator token configuration") from None
    if not isinstance(roles, dict) or any(
        not token
        or ":" in token
        or any(char.isspace() for char in token)
        or role not in ("viewer", "operator", "admin")
        for token, role in roles.items()
    ):
        raise ValueError("invalid operator token configuration")
    if not roles:
        if not settings.insecure_dev:
            raise ValueError("operator tokens required outside insecure development mode")
        warnings.warn("operator authorization disabled in insecure development mode", stacklevel=2)
    return roles


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    token_roles = _parse_token_roles(settings)
    data_dir = Path(settings.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(settings.audit_log_path)
    store = Store(settings.db_path, audit=audit)

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        yield

    app = FastAPI(title="ShadowGate", lifespan=lifespan,
                  openapi_url="/openapi.json" if settings.insecure_dev else None)
    app.state.store = store
    app.state.audit = audit

    ROLE_ORDER = {"viewer": 0, "operator": 1, "admin": 2}

    def require_role(role: str) -> Callable[[Request], None]:
        def dep(request: Request) -> None:
            if not token_roles:
                return  # dev mode: no tokens configured, open
            header = request.headers.get("authorization", "")
            scheme, _, token = header.partition(" ")
            if scheme.lower() == "basic":
                try:
                    decoded = base64.b64decode(token, validate=True).decode()
                except ValueError:
                    decoded = ""
                _, _, token = decoded.partition(":")
            elif scheme.lower() != "bearer":
                token = ""
            if token not in token_roles:
                headers = (
                    {"WWW-Authenticate": 'Basic realm="shadowgate"'}
                    if request.url.path.startswith("/ui") else None
                )
                raise HTTPException(status_code=401, detail="invalid operator credential",
                                    headers=headers)
            actual = token_roles[token]
            if ROLE_ORDER.get(actual, -1) < ROLE_ORDER[role]:
                raise HTTPException(status_code=403, detail=f"requires role {role}")

        return dep

    reads = APIRouter(dependencies=[Depends(require_role("viewer"))])

    rate_hits: dict[str, list[float]] = defaultdict(list)

    def rate_limited(request: Request) -> None:
        key = f"{request.client.host if request.client else 'unknown'}:{request.url.path}"
        now = time.monotonic()
        window = [t for t in rate_hits[key] if now - t < 60]
        rate_hits[key] = window
        if len(window) >= settings.rate_limit_per_minute:
            raise HTTPException(status_code=429, detail="rate limit exceeded")
        window.append(now)

    def get_store() -> Store:
        store: Store = app.state.store
        return store

    def get_audit() -> AuditLog:
        audit: AuditLog = app.state.audit
        return audit

    def require_agent(request: Request, store: Store = Depends(get_store)) -> str:
        token = request.headers.get("X-ShadowGate-Agent-Token", "")
        agent_id = store.authenticate_agent(token) if token.strip() else None
        if agent_id is None:
            raise HTTPException(status_code=401, detail="invalid agent credential")
        return agent_id

    @app.post("/tokens", dependencies=[Depends(rate_limited), Depends(require_role("admin"))])
    def mint_token(req: MintRequest | None = None,
                   store: Store = Depends(get_store)) -> dict[str, str]:
        return {"token": store.mint_token(agent_id=req.agent_id if req else None)}

    @app.post("/enroll", dependencies=[Depends(rate_limited)])
    def enroll(req: EnrollRequest, response: Response,
               store: Store = Depends(get_store)) -> dict[str, str]:
        outcome, secret = store.enroll_agent(req.agent_id, req.token, req.tags)
        if outcome == EnrollOutcome.INVALID_TOKEN:
            raise HTTPException(status_code=403, detail="invalid or burned token")
        if outcome == EnrollOutcome.CONFLICT:
            raise HTTPException(status_code=409, detail="agent already enrolled")
        assert secret is not None
        response.headers["Cache-Control"] = "no-store"
        return {"status": "enrolled", "agent_id": req.agent_id, "agent_token": secret}

    @app.post("/jobs", dependencies=[Depends(require_role("operator"))])
    def create_job(req: JobRequest, store: Store = Depends(get_store)) -> dict[str, str]:
        import uuid

        job_id = str(uuid.uuid4())
        with store.transaction():  # no queued job without its audit entry
            store.queue.enqueue(job_id, req.agent_id, req.action, req.params)
            store.audit.append("job_enqueued", actor="operator", target=req.agent_id,
                               detail={"job_id": job_id, "action": req.action})
        return {"job_id": job_id, "status": "queued"}

    @app.post("/agent/poll")
    def agent_poll(agent_id: str = Depends(require_agent),
                   store: Store = Depends(get_store)) -> dict[str, Any]:
        with store.transaction():  # if the audit write fails, the job stays queued
            job = store.queue.claim_next(agent_id=agent_id)
            if job is None:
                return {"job": None}
            store.audit.append("job_claimed", actor=agent_id, target=job.id,
                               detail={"action": job.action})
        return {"job": {"id": job.id, "action": job.action, "params": job.params}}

    @app.post("/agent/result")
    def agent_result(req: ResultRequest, agent_id: str = Depends(require_agent),
                     store: Store = Depends(get_store)) -> dict[str, str]:
        # One unit: if the audit write or the run engine fails, the job stays `running`
        # and the agent's retry is accepted, instead of returning `duplicate` forever.
        with store.transaction():
            outcome = store.queue.complete(
                req.job_id, agent_id=agent_id, success=req.ok, data=req.data
            )
            if outcome == CompletionOutcome.ACCEPTED:
                store.audit.append("job_completed", actor=agent_id, target=req.job_id,
                                   detail={"ok": req.ok, "error": req.error})
                store.engine.on_job_result(req.job_id, req.ok)
        if outcome == CompletionOutcome.NOT_FOUND:
            raise HTTPException(status_code=404, detail="unknown job")
        if outcome == CompletionOutcome.CONFLICT:
            raise HTTPException(status_code=409, detail="job not in running state")
        if outcome == CompletionOutcome.DUPLICATE:
            return {"status": "duplicate"}
        return {"status": "recorded"}

    @app.post("/runbooks", dependencies=[Depends(require_role("admin"))])
    def register_runbook(body: dict[str, Any], store: Store = Depends(get_store)) -> dict[str, Any]:
        import json as _json

        from shadowgate.server.orchestrator import parse_runbook, validate

        spec = _json.dumps(body)
        runbook = parse_runbook(_json.dumps(body))
        errors = validate(runbook)
        if errors:
            raise HTTPException(status_code=400, detail=errors)
        store.engine.register_runbook(runbook, spec)
        return {"name": runbook.name, "steps": [s.name for s in runbook.steps]}

    @app.post("/runs", dependencies=[Depends(require_role("operator"))])
    def start_run(req: RunRequest, store: Store = Depends(get_store)) -> dict[str, Any]:
        from shadowgate.server.orchestrator import parse_runbook

        spec = store.engine.get_runbook_spec(req.runbook)
        if spec is None:
            raise HTTPException(status_code=404, detail="unknown runbook")
        runbook = parse_runbook(spec)
        run_id = store.engine.start_run(runbook, store.list_agents())
        return {"run_id": run_id, "status": "running"}

    @reads.get("/runs/{run_id}")
    def run_status(run_id: str, store: Store = Depends(get_store)) -> dict[str, Any]:
        status = store.engine.run_status(run_id)
        if status is None:
            raise HTTPException(status_code=404, detail="unknown run")
        return status

    @reads.get("/agents")
    def agents(store: Store = Depends(get_store)) -> dict[str, Any]:
        return {"agents": store.list_agents()}

    @reads.get("/jobs")
    def jobs(store: Store = Depends(get_store)) -> dict[str, Any]:
        return {"stats": store.queue.stats()}

    @reads.get("/audit")
    def audit_log(audit: AuditLog = Depends(get_audit), verify: bool = False) -> dict[str, Any]:
        if not verify:
            return {"entries": audit.entries(), "verified": None}
        result = audit.verify()
        return {"entries": audit.entries(), "verified": result.ok,
                "verification": result.as_dict()}

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/")
    def root() -> Any:
        from starlette.responses import RedirectResponse

        return RedirectResponse(url="/ui")

    from starlette.templating import Jinja2Templates

    templates = Jinja2Templates(directory=str(Path(__file__).parent.parent / "web" / "templates"))

    def render(request: Request, name: str, context: dict[str, Any]) -> Any:
        return templates.TemplateResponse(request, name, context)

    @reads.get("/ui")
    def ui(request: Request) -> Any:
        return render(request, "agents.html", {"agents": store.list_agents()})

    @reads.get("/ui/agents")
    def ui_agents(request: Request) -> Any:
        return render(request, "agents.html", {"agents": store.list_agents()})

    @reads.get("/ui/jobs")
    def ui_jobs(request: Request) -> Any:
        return render(request, "jobs.html", {"stats": store.queue.stats()})

    @reads.get("/ui/runs")
    def ui_runs(request: Request) -> Any:
        return render(request, "runs.html", {"runs": store.engine.list_runs()})

    app.include_router(reads)
    return app
