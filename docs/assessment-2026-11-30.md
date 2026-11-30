# ShadowGate — Engineering Assessment (2026-11-30)

Assessment-only. No application source, tests, config, or tracked files were
changed. Commit assessed: `b9f2183` (main, clean working tree).

> **Historical snapshot.** This describes the code *before* the M7 change set.
> S1, S2, S3 and S6 were fixed in M7. Current status, later findings and the
> roadmap live in [`tracker.md`](tracker.md).

**Evidence labels**

- **Verified**: reproduced locally, by running the test suite or a local probe against a temp-dir `TestClient` instance with no network.
- **Static**: read in code and not executed.
- File references are `path:line` relative to the repo root.

**Probes P1–P11.** These were throwaway local scripts. Each one built a fresh app with
`create_app(Settings(...))` on temporary paths, drove it through FastAPI's `TestClient`,
and checked one finding. They are not part of the repository; each finding below
describes its reproduction. The M7 fixes are now covered by tests in `tests/`:

| Probe | Finding | Covering test(s) after M7 |
|---|---|---|
| P1 | Launcher token variable ignored | `test_config_auth.py::test_t1e_env_alias_enables_rbac`, `test_env_precedence.py` |
| P2 | Malformed token JSON fails open | `test_config_auth.py::test_t1a_*`, `test_t1b_*`, `test_t1c_*` |
| P3a–c | Anonymous or cross-agent poll and result | `test_agent_auth.py::test_t2h_*`, `test_t2i_*`, `test_t2j_*`, `test_t2m_*`, `test_t2n_*` |
| P3d | Read routes without RBAC | `test_auth.py::test_t3a_*`, `test_t3d_*` |
| P4 | `/enroll` needed an admin bearer | `test_agent_auth.py::test_t2a_*` |
| P11 | Re-enrollment overwrote an agent | `test_agent_auth.py::test_t2c_*` |
| P5–P10 | Runbook, result, and audit defects | Open; reproduction steps in the findings below |
| gate probe | Plugin gate accepts a transplanted manifest | Open (S4); reproduction in S4 below |

**Method.** Separate passes covered implementation and dependencies, architecture
against the docs, test coverage, code quality and CI, and library documentation. Every
finding included here was either reproduced locally or checked against the source.

---

## 1. Executive summary

ShadowGate is a small codebase: about 1.3k lines of Python under `src/`. It is
cleanly typed and lint-clean. Ruff, `mypy --strict`, and **17/17 tests** all pass
(Verified).

The green build hides a structural gap. The project's central security claims are
mTLS agent identity, signed plugins, "agents only pull their own work", and
tamper-evident audit. **None of them holds in the running application.**

- **Agent endpoints are unauthenticated.** `/agent/poll` and `/agent/result` take an `agent_id` or `job_id` from the request body. Any caller can claim any agent's jobs and forge or overwrite any job's result. (Verified)
- **The bundled launcher turns RBAC off.** `run.sh` exports `SHADOWGATE_API_TOKENS`. The setting is actually read from `SHADOWGATE_API_TOKENS_JSON`, so the server starts in open "dev mode". Malformed token JSON also fails open. (Verified)
- **`crypto/mtls.py` and `plugins/gate.py` are never called.** The plugin gate also does not bind a signature to the plugin's code: a copied signed manifest approves any package. (Verified)
- **The runbook engine has correctness bugs.** It can dispatch dependent steps before their dependencies finish. A failing compensation step re-enqueues itself without limit. A step that matches zero agents hangs the run forever. (All Verified)
- **Job result payloads are discarded.** (Verified)

The architecture is a sensible base: a single SQLite store, an atomic
`UPDATE … RETURNING` claim, a DAG engine, and a hash-chained audit log. The
problems are in wiring and enforcement, not in the overall design.

## 2. Architecture

```
operator (curl / browser)
   │  bearer token (RBAC) — only on some routes
   ▼
FastAPI app  (server/app.py, built at import time: app = create_app())
   ├── Store (server/store.py)      one sqlite3 conn, WAL, check_same_thread=False
   │     ├── tables: agents, enroll_tokens
   │     ├── SqlQueue (server/queue.py)   table qjobs, atomic claim
   │     └── RunEngine (server/runs.py)   runbooks, runs, run_steps, run_step_agents, run_jobs
   ├── AuditLog (server/audit.py)   JSONL file, SHA-256 chain (outside the DB transaction)
   ├── orchestrator.py              YAML parse/validate/topo/tag-match
   └── Jinja2 templates (/ui*)      read-only tables; HTMX loaded but unused
        ▲
        │ plain HTTP, no agent credential
agent library (not runnable from CLI)
   Poller (agent/poll.py) → Executor (agent/executor.py) → Registry (plugins/base.py)
        └─ builtins: system_info, disk_health, file_fetch, service_status

Not used at runtime: crypto/mtls.py, plugins/gate.py, plugins/loader.load_entry_points,
server/models.py (SQLAlchemy async ORM), cli/main.py (stub).
```

**Stack**

- Python ≥3.12, FastAPI 0.142, Uvicorn 0.54, Pydantic 2.13, pydantic-settings, stdlib `sqlite3`
- PyYAML, cryptography 50, httpx, Jinja2
- Tooling: uv, hatchling, ruff, mypy strict, pytest, GitHub Actions
- These are lockfile versions from `uv.lock`.

**Unused dependencies**

- SQLAlchemy and aiosqlite are used only by the dead `models.py`.
- itsdangerous and python-multipart have no consumer.
- Starlette is imported directly but is only a transitive dependency.

## 3. Feature implementation status

| Feature | Status | Evidence |
|---|---|---|
| One-time enrollment tokens (mint, single burn) | Implemented and verified | `tests/test_server.py:23`; `store.py:66-78` |
| Token expiry (30 min TTL) | Implemented, unverified | `store.py:55-78`; no test |
| Atomic exactly-once claim | Implemented and verified | `tests/test_queue.py` (8 threads × 40 jobs) |
| Bearer RBAC viewer/operator/admin | Partial: missing on `/agent/*`, `/jobs`, `/runs/{id}`, `/ui*`; fails open | `app.py:63-82,126-218`; probes P1, P2, P3d |
| Rate limiting | Partial: `/tokens` and `/enroll` only; in-memory and unbounded | `app.py:84-93`; `tests/test_auth.py:58` |
| Agent self-enrollment | Not implemented as documented: `/enroll` requires an **admin** bearer token | `app.py:107`; probe P4 |
| mTLS agent identity / cert pinning | Partial: CA and cert generation code only, never called; no TLS config; agent uses a plain `httpx.Client()` | `crypto/mtls.py`; `agent/poll.py:31` |
| Signed third-party plugins | Partial: gate exists but is not wired; signature not bound to code | `plugins/gate.py:47-57`; `loader.py:20-31`; gate probe |
| Builtin actions | Implemented; `system_info` verified, others unverified | `tests/test_plugins.py` |
| Agent poll/execute loop | Implemented, unverified; no tests; no entry point | `agent/poll.py` |
| Job results storage | **Not implemented**: `data` dropped | `queue.py:80-85`; probe P9 |
| Runbook DAG, fan-out, concurrency cap | Implemented with bugs; happy-path test passes | `tests/test_runs.py`; probes P5, P7 |
| Compensation on failure | Implemented with bugs | probe P6 |
| Audit hash chain | Implemented. Detects in-place edits (verified); does **not** detect tail truncation (verified); no append locking | `tests/test_audit.py`; probe P10 |
| Dashboard `/ui` | Partial: three read-only tables, unauthenticated, HTMX unused, `web/static` empty and unmounted | `app.py:204-218`; `templates/` |
| Long polling | Not implemented: short poll with 1 s sleep | `app.py:126-133`; `poll.py:30-37` |
| Re-queue of crashed jobs | Planned ("future" in threat model) | `docs/threat-model.md` |
| CLI `server`/`agent`/`plugin` | Planned: prints "not yet wired" and exits 0 | `cli/main.py:19` |
| `insecure_dev` mode | Planned: setting never read | `config.py:13` |
| Async SQLAlchemy persistence | Dead code | `server/models.py` |
| Multi-worker / production deployment | Unknown: shared sqlite conn across the threadpool with no lock, in-memory rate limiter; not tested | `store.py:24` |

## 4. Technical findings, bugs, and risks

Severity reflects ShadowGate's stated purpose: a fleet control plane exposed to
agents over the network.

### Critical / High: security

| # | Finding | Evidence | Status |
|---|---|---|---|
| S1 | **Agent endpoints have no authentication or ownership checks.** Anyone who can reach the server can (a) claim any agent's queued jobs by sending its `agent_id`, which leaks job params and denies the real agent the work; (b) post results for any `job_id`; (c) flip a terminal job `done`→`failed`; (d) post results for nonexistent jobs, which are still audited. Through `on_job_result`, a forged failure also fails runbook runs and triggers compensation. | `app.py:126-141`, `queue.py:80-85` | Verified (P3a–c) |
| S2 | **Auth fails open.** (a) `run.sh:6` and `docs/threat-model.md` use `SHADOWGATE_API_TOKENS`, but the field is `api_tokens_json` with prefix `SHADOWGATE_`. The real variable is `SHADOWGATE_API_TOKENS_JSON`, so the launcher runs fully open. (b) Invalid JSON is caught and treated as "no tokens", which means open. (c) Valid JSON of the wrong type (e.g. a list) leads to HTTP 500 (independent review, Verified). | `config.py:7,18`, `app.py:65-73` | Verified (P1, P2) |
| S3 | **Read routes skip RBAC.** `/jobs`, `/runs/{id}`, `/ui`, `/ui/agents`, `/ui/jobs`, and `/ui/runs` return fleet data with no token even when RBAC is on. `/agents` has the same data but is protected. | `app.py:168-218` | Verified (P3d) |
| S4 | **Plugin gate authenticates metadata, not code.** The verifier checks that *some* signed manifest exists in the dist-info. It never compares it to the entry point, the distribution name, or a code digest. Copying any signed manifest into a malicious package passes. The gate is also optional (`allow=None` loads everything) and not called anywhere. | `gate.py:47-57`, `loader.py:20-31` | Verified (gate probe) |
| S5 | **The mTLS claim is not backed by code.** Nothing calls `ensure_ca` or `issue_agent_cert`. Uvicorn is not started with TLS or client-cert verification (Uvicorn defaults to `CERT_NONE`, per the Uvicorn docs). Enrollment returns no cert. | `crypto/mtls.py`, `run.sh:21`, `poll.py:31` | Static |
| S6 | **Re-enrollment overwrites an existing agent.** A new token plus an existing `agent_id` silently replaces its tags, which changes which runbooks target it. This contradicts "agent can't re-enroll". | `store.py:80-86` | Verified (P11) |
| S7 | **Audit chain cannot detect deletion of trailing entries.** No anchor or checkpoint exists. There is no lock around read-last-hash-then-append, so concurrent requests can fork the chain. Each append re-reads the whole file, which makes total append cost O(n²). | `audit.py:35-76` | Verified (P10), race Static |
| S8 | **Builtin hygiene.** `file_fetch` reads the *whole* file into memory before slicing, accepts any path, and returns only a length. `service_status` returns `ok=True` regardless of exit code. `disk_health` accepts any path. Agents act only on server-issued jobs, so with S1 open anyone can direct these actions at agents. | `plugins/builtin/*.py` | Static |

### High / Medium: correctness

| # | Finding | Evidence | Status |
|---|---|---|---|
| C1 | **DAG ordering violated.** After any successful result, `_maybe_advance` calls `_schedule` on *every* non-compensation step before checking dependencies. With free capacity, a dependent step starts while its dependency is still running. The existing test passes only because of the order it polls in. | `runs.py:156-160` | Verified (P5) |
| C2 | **Compensation loops and over-triggers.** Each failed tracked job, including a failed *compensation* job, calls `_fail_run` again. That re-enqueues all compensations every time (5/5 polls produced new compensation jobs; 6× `run_failed`). It also compensates steps that never ran, and marks compensation `done` at enqueue time. | `runs.py:139-141,217-250` | Verified (P6) |
| C3 | **Zero-target steps hang runs.** A step matching no agents stays `pending` and the run stays `running` forever. This applies to both root and dependent steps, and to an empty `steps: []` runbook (independent review). | `runs.py:97-103,197-205` | Verified (P7) |
| C4 | **Unknown target keys match everything.** `targets: {tags: linux}` is a typo for `tag`, but it fans out to *all* agents. | `orchestrator.py:125-133` | Static; independently Verified |
| C5 | **Malformed runbooks lead to 500.** Missing `steps`/`name`/`action` or wrong types raise from `parse_runbook` before validation. | `app.py:143-155`, `orchestrator.py:52-72` | Verified (P8: 4/4 → 500) |
| C6 | **In-flight runs follow edited runbooks.** `INSERT OR REPLACE` by name; runs reload the spec by name during advance and compensation. | `runs.py:44-48,149,221` | Static |
| C7 | **Results discarded and work lost.** `complete()` ignores `data`. The Poller ignores the result POST's status. Claimed jobs never expire, so a crashed agent leaves them `running` forever. | `queue.py:80-85`, `poll.py:24-28` | Verified (P9), rest Static |
| C8 | **No transactional boundaries.** Token burn commits before agent insert. Enqueue commits before run tracking rows. One sqlite connection is shared across FastAPI's threadpool with no lock. The audit write is outside the DB. The `store.py` docstring claims the opposite. | `store.py:1-5,24,66-86`, `runs.py:108-122` | Static |
| C9 | **Import-time side effects.** `app = create_app()` at module import creates `shadowgate.db` and `.shadowgate/` in the CWD. That is why both exist in the repo root. `data_dir` does not relocate `db_path`/`audit_log_path`. | `app.py:223`, `config.py:9-15` | Static; independently Verified |

### Maintainability / technical debt

- `server/models.py` is a full async ORM with a conflicting `jobs` schema. Nothing uses it, and it pulls in two dependencies.
- No logging anywhere. Broad `except Exception` in the executor, signing, and poller.
- Function-local imports throughout `app.py` and `runs.py`.
- Test `Settings(...)` fixture copied four times; no `conftest.py`.
- 7 of 13 settings do nothing: `insecure_dev`, `org_key_path`, `ca_*`, `host`, `port`, `data_dir` as a base path.
- HTMX is loaded from unpkg with no SRI and is unused.
- CI: mypy excludes `tests/`; no `--frozen`/`uv lock --check`; no coverage; uv pinned to 0.12.22 while the lock was produced locally with 0.13.x.

## 5. Testing assessment

**Verified run.** The scratch venv was created with `uv sync --frozen --extra dev`.

```
17 passed, 1 warning (Starlette httpx deprecation)
ruff check src tests      → All checks passed!
mypy (strict, package)    → Success: no issues found in 32 source files
```

**Coverage.** This is a static map; no coverage tool is installed.

| Module | State |
|---|---|
| queue | well covered |
| orchestrator, audit, signing, app, runs | partial |
| `crypto/mtls.py`, `plugins/gate.py`, `agent/poll.py`, `cli/main.py`, `server/models.py` | **no tests at all** |

**Highest-value missing tests:**

1. Agent endpoints reject unauthenticated or other-agent callers. Today this would fail, which means it is a finding (S1).
2. A result from agent B for agent A's job is rejected; terminal state is immutable.
3. Plugin gate: unsigned, tampered, and *transplanted* manifests are rejected before `ep.load()`.
4. RBAC on every route, including `/ui*`, `/jobs`, and `/runs/{id}`. Startup fails on missing or invalid token config.
5. Runbook engine: a dependent step does not start before its dependencies are `done` with 2+ agents and spare capacity. Compensation runs once per failed step. A zero-target step and an empty runbook terminate. An unknown selector key is rejected.
6. Malformed runbook → 400 with errors.
7. Audit: reorder, delete-middle, delete-tail, and corrupt-line cases.
8. Token expiry; re-enrolling an existing `agent_id`.

**Note on the environment.** During this assessment, an agent ran `uv run mypy`
and uv rebuilt the gitignored `.venv` without the dev extras. Plain
`uv run pytest` then fell through to the system pytest and failed to import.
That was caused by the assessment, not the project. Following the README
(`uv sync --extra dev` first) works. To restore your local env, run
`uv sync --extra dev`.

## 6. Documentation gaps

- **README**
  - says "12 passing"; there are 17.
  - Quickstart `curl`s work only because auth is off.
  - lists HTMX, `web/static`, and plugin gating as working features.
- **`docs/architecture.md`**
  - shows "HTTPS/mTLS" between server and agent, and "long-polls"; neither exists.
  - says the agent runs a "signed plugin registry", which isn't wired.
- **`docs/threat-model.md`**
  - wrong env var name (`SHADOWGATE_API_TOKENS`).
  - "certs pinned at enrollment" and "agents only ever pull work that names their own agent id" are not enforced.
  - "idempotent `complete`" is false.
  - "Compromised plugin package: signature gate blocks load" is false (S4).
- **`store.py` docstring:** claims shared transactional semantics with the audit chain; it doesn't have them.
- **Missing docs**
  - how to run an agent (impossible without writing code)
  - configuration reference
  - API reference beyond the curl snippet
  - deployment and TLS guidance

## 7. Prioritized recommendations

| Pri | Recommendation | Addresses |
|---|---|---|
| P0 | Fail-closed auth config, plus authenticated agent identity bound to poll/result and job ownership | S1, S2, S6, part of C7 |
| P0 | RBAC on every non-health route, including `/ui*` | S3 |
| P1 | Fix the run engine: dependency gating inside `_schedule`, single guarded failure transition, compensation only for executed steps and only once, zero-target semantics, spec snapshot per run, selector validation | C1–C4, C6 |
| P1 | Schema-validate runbooks (Pydantic model) → 400 | C5 |
| P1 | Persist result payloads; conditional `complete` (`WHERE status='running' AND agent_id=?`); claim lease and re-queue | C7 |
| P2 | Transactions per logical operation; lock audit append; audit head checkpoint | C8, S7 |
| P2 | Plugin gate: sign `{dist name, version, entry points, file digests}`, verify against installed files, make the gate mandatory, wire it into the agent | S4 |
| P2 | Decide on mTLS (see §9) and either implement it or remove the claims | S5 |
| P3 | Wire the CLI (`server`, `agent`); remove `models.py` and unused deps; logging; `conftest.py`; coverage + `--frozen` in CI; docs corrections | debt, docs |

## 8. Proposed roadmap

1. **M7: Trust boundary (P0).** Auth fail-closed, agent credentials, ownership checks, full RBAC, doc corrections for the env var. *About 1–2 days.*
2. **M8: Orchestration correctness (P1).** Run-engine fixes with regression tests for P5–P8, runbook schema, result persistence, conditional completion, claim leases.
3. **M9: Durability and audit (P2).** Transactions, a serialized audit writer, chain head anchoring, per-request connections or a connection lock.
4. **M10: Supply chain and transport (P2).** Bound plugin signatures plus a mandatory gate in the agent; mTLS via a TLS-terminating proxy that forwards a verified client identity, or native Uvicorn `--ssl-cert-reqs 2` plus agent cert issuance at enrollment.
5. **M11: Usability and debt (P3).** Working `shadowgate server|agent` CLI, dashboard auth (session + CSRF if write actions are added), remove dead code and dependencies, logging, CI hardening, README and doc refresh.

## 9. Next task (recommended): M7 — close the agent trust boundary

**Why first.** Every other feature depends on knowing *who* is calling:

- job ownership
- result integrity
- run-state transitions
- compensation triggers
- audit attribution

Today that trust boundary doesn't exist (S1), and the shipped launcher disables
the operator one (S2). Fixing the run engine first would make the correct state
transitions just as forgeable by any caller. The change is also small and
contained to `app.py`, `store.py`, `queue.py`, and `config.py`, and it is easy to
test.

**Scope.** Use per-agent credentials now; mTLS is deferred to M10. Uvicorn does
not expose the verified peer certificate to the app, so mTLS needs its own design
decision.

1. **Fail-closed config.**
   - Accept `SHADOWGATE_API_TOKENS_JSON` (and optionally alias `SHADOWGATE_API_TOKENS`).
   - Startup **fails** on invalid JSON or a non-`dict[str, role]` value.
   - An empty token map is allowed only when `insecure_dev=true`, and then a warning is logged.
2. **Agent credentials.**
   - `/enroll` is authorized by the one-time token alone; the admin bearer is no longer required.
   - Enrollment returns a random per-agent secret. Only its hash is stored.
   - Re-enrolling an existing `agent_id` is rejected unless an admin explicitly revokes it first.
3. **Bound agent endpoints.**
   - `/agent/poll` and `/agent/result` require the agent secret.
   - The agent id is taken from the credential, not the body.
4. **Ownership.**
   - `qjobs` records the claiming agent.
   - `complete()` updates only `WHERE id=? AND agent_id=? AND status='running'`.
   - Otherwise it returns 404/409 and writes nothing to the audit log or the run engine.
5. **RBAC everywhere.** `viewer` or higher on `/jobs`, `/runs/{id}`, and `/ui*`.
6. **Poller.** Sends the credential and checks the result response status.
7. **Docs.** Fix `run.sh`, the README quickstart, and the threat model's env var and claims.

**Acceptance criteria**

- [ ] `run.sh` (default env) starts with RBAC active: `curl -X POST :8080/tokens` without a header → 401.
- [ ] Invalid or ill-typed token JSON → process exits non-zero with a clear error. Empty map without `insecure_dev` → exits non-zero.
- [ ] `/enroll` with a valid one-time token and no bearer → 200 and returns an agent secret. The secret is stored hashed in SQLite.
- [ ] Re-enrolling an existing `agent_id` → 409.
- [ ] `/agent/poll` and `/agent/result` without a credential → 401. Agent B's credential cannot claim or complete agent A's job → 403/404, and qjobs status is unchanged.
- [ ] A second result for a terminal job → 409; status is unchanged and no extra `job_completed` audit entry is written.
- [ ] A result for an unknown `job_id` → 404, with no audit entry.
- [ ] Every route except `/healthz` and `/` returns 401 without a token when RBAC is configured (one parametrized test over `app.routes`).
- [ ] The behaviors behind probes P1–P4 and P11 are covered by tests and no longer reproduce (see the probe table above).
- [ ] Existing tests are updated to authenticate. The full suite, ruff, and `mypy --strict` pass.
- [ ] README, `run.sh`, and `docs/threat-model.md` use the correct variable and describe agent auth accurately.
