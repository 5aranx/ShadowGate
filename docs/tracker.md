# ShadowGate — Development Tracker

This is the living tracker. The dated assessment it was built from is
[`assessment-2026-11-30.md`](assessment-2026-11-30.md), which defines finding IDs
S1–S8 and C1–C9 and probes P1–P11.

- **Baseline:** `b9f2183`, 17/17 tests passing, ruff and `mypy --strict` clean.
- **Last updated:** 2026-11-30 (Blocker 3 fix, license, documentation cleanup; §10)
- **Status values:** `Planned` → `Ready` → `In progress` → `In review` → `Done`, or `Blocked`

## 0. Status board

| ID | Task | Pri | Cx | Status | Depends on |
|---|---|---|---|---|---|
| **M7** | **Trust boundary change set = T1 + T2 + T3** | **P0** | **High** | **Verified: PASS WITH ISSUES (§8). B1, B3 and B6 resolved (§10); release still NOT READY because of B2, B4 and B5 (§9)** | none |
| T1 | Fail-closed operator auth config, plus app factory | P0 | Med | In review (M7) | none |
| T2 | Agent identity and job ownership | P0 | High | In review (M7) | T1 |
| T3 | RBAC on every non-public route, including the dashboard | P0 | Med | In review (M7) | T1, T2 |
| T4 | Dependency-gated scheduling | P1 | Med | Planned | M7, T8 |
| T5 | Single failure transition; bounded compensation | P1 | High | Planned | T4 |
| T6 | Zero-target steps and empty runbooks terminate | P1 | Med | Planned | T4 |
| T7 | Runbook schema validation → 400; strict selectors | P1 | Med | Planned | none (serialize with T8 on `app.py`) |
| T8 | Per-run runbook spec snapshot | P1 | Med | Planned | T7 |
| T9 | Result persistence, claim attempt and lease, re-queue | P1 | High | Planned | M7, T5 |
| T10 | Working `shadowgate server` / `shadowgate agent` CLI | P1 | Med | **Done (§12)** | M7 |
| T23 | Enqueue validation (target agent must exist) | P1 | Low | Planned | M7 |
| T11 | Transaction boundaries and connection serialization | P2 | High | **Done (§11, §14)** | M7 |
| T12 | Serialized, anchored, O(1) audit log | P2 | High | **Done (§11, §14):** local anchor; signed/off-host checkpoints not done | T11 |
| T13 | Artifact-bound, mandatory plugin verification | P2 | High | Planned | T10 |
| T14 | Transport identity (TLS / mTLS) decision and implementation | P2 | Med | **Done (§14):** owner chose built-in TLS; mTLS not done | M7 |
| T15 | `data_dir` as base path; no CWD side effects | P2 | Med | Planned | T1 |
| T16 | Builtin action hardening | P2 | Med | Planned | none |
| T17 | Documentation truth sweep | P2 | Med | Planned | after T10, T13, T14 |
| T24 | Agent credential rotation / revocation (admin) | P2 | Med | Planned | M7 |
| T18 | Remove dead `models.py` and unused dependencies | P3 | Low | **Done (§13)** | none |
| T19 | Structured logging with secret redaction | P3 | Med | Planned | M7 |
| T20 | Test infrastructure and reproducible CI | P3 | Med | Planned | none (conftest part pulled into M7) |
| T21 | Dashboard asset cleanup (HTMX, static) | P3 | Low | Planned | T3 |
| T22 | Bounded rate limiter, Retry-After, long-poll | P3 | High | Planned | T9, T11 |

**Changes from the assessment's draft roadmap:**
- **T1, T2 and T3 are now one change set, M7.** Independent review showed that T2 on its own can be bypassed in the default open config: an anonymous caller can mint a token, enroll, and queue jobs, so an authenticated agent runs attacker jobs.
- **T15's import-time `app = create_app()` removal moved into T1.** Without it, fail-closed config would make every import of the module fail.
- **T20's `tests/conftest.py` moved into M7,** so the test fixture isn't copied a fifth time.
- **T23 and T24 were added** from review findings.

### Owner decisions needed

| # | Decision | Recommendation |
|---|---|---|
| OD1 | How do pre-existing agents (no credential after migration) get a credential? | **Admin mints an enrollment token bound to that `agent_id`; enrolling with it claims the row once.** Unbound tokens can only create *new* agents. (Rejected: "any token may claim a legacy id", which reopens S6.) |
| OD2 | How does a browser reach `/ui` once it needs auth? | **Accept the viewer token as the HTTP Basic password on `/ui*`** (browser-native prompt; read-only GETs, so no CSRF surface). Alternative: bearer-only, which leaves the dashboard unusable from a plain browser. |
| OD3 | Default credentials in `run.sh` (`admin-token`, …) | Keep them for loopback-only local dev and document them clearly. Alternative: generate random tokens into `.shadowgate/` (gitignored). |
| OD4 | T14 scope: implement mTLS, or remove the claim and require server-side TLS + agent tokens | Decide before T17. It does not block M7. |

---

## 1. Prioritized backlog: task details

Each task lists:

- Problem
- Evidence
- Expected behavior
- Files
- Dependencies
- Approach
- Tests and validation
- Acceptance
- Risks
- Complexity

The full M7 plan (T1–T3) is in §2.

### P0 — Critical security

**T1 · Fail-closed operator auth config**

- **Problem:** The launcher's env var is ignored, and bad or empty token config opens every operator route.
- **Evidence:** `config.py:7,18`; `run.sh:6`; `app.py:65-73`; probes P1 and P2.
- **Expected:**
  - `SHADOWGATE_API_TOKENS_JSON` (alias `SHADOWGATE_API_TOKENS`) is honored.
  - Invalid JSON, a non-object, an unknown role, or a blank key aborts startup.
  - An empty map is allowed only with `insecure_dev=true`, with a warning.
  - Importing the module creates no files.
- **Files:** `config.py`, `server/app.py`, `run.sh`, `README.md`, `docs/threat-model.md`, tests.
- **Deps:** none.
- **Approach:** see §2.
- **Tests:** see §2 (T1-a … T1-f).
- **Acceptance:** see §4.
- **Risks:**
  - Anything using `shadowgate.server.app:app` must switch to `--factory … :create_app`.
  - Tests that relied on implicit open mode must set `insecure_dev=True`.
- **Cx:** Med.

**T2 · Agent identity and job ownership**

- **Problem:** Agent routes are anonymous; agent id and job id come from the request body; results can be forged, flipped, or sent for nonexistent jobs; re-enrollment overwrites existing agents.
- **Evidence:** `app.py:107-141`; `queue.py:80-85`; `store.py:80-86`; probes P3a–c, P4, P11.
- **Expected:**
  - Each agent gets a credential that is shown once and stored hashed.
  - Poll and result calls are bound to that credential.
  - Completion is conditional on owner and state; retries are idempotent.
  - Re-enrollment can't take over an agent.
- **Files:** `server/store.py`, `server/queue.py`, `server/app.py`, `agent/poll.py`, tests, docs.
- **Deps:** T1 (ships in the same change set).
- **Approach:** see §2.
- **Tests:** see §2 (T2-a … T2-p).
- **Acceptance:** see §4.
- **Risks:**
  - Existing agents get 401 until re-provisioned (OD1).
  - The `Poller` constructor changes.
  - Five existing tests need updating.
  - The shared-connection transaction hazard, which §2 avoids.
- **Cx:** High.

**T3 · RBAC on every non-public route**

- **Problem:** `/jobs`, `/runs/{id}` and `/ui*` are readable anonymously, and FastAPI's `/docs` and `/openapi.json` are public.
- **Evidence:** `app.py:168-218`; probe P3d.
- **Expected:** Every route needs a role except `/healthz`, `/`, `/enroll` (token-authorized) and `/agent/*` (agent-authorized). Docs are disabled unless `insecure_dev`.
- **Files:** `server/app.py`, tests.
- **Deps:** T1, T2.
- **Approach:** see §2.
- **Tests:** see §2 (T3-a … T3-d).
- **Acceptance:** see §4.
- **Risks:**
  - Browser access to the dashboard (OD2).
  - Route-inventory test upkeep.
- **Cx:** Med.

### P1 — Essential functionality

**T4 · Dependency-gated scheduling**

- **Problem:** A dependent step is dispatched while its dependency is still running.
- **Evidence:** `runs.py:156-160` (refill loop schedules every step); probe P5.
- **Expected:** A step is scheduled only when all its `depends_on` steps are `done`. The cap holds across parallel branches.
- **Files:** `server/runs.py`, `tests/test_runs.py`.
- **Deps:** M7, T8 (both edit `runs.py`; serialize as T8 → T4 → T5 → T6).
- **Approach:**
  - Move the readiness check into `_schedule` (deps done and step not terminal).
  - Close finished steps before refilling.
  - Compute capacity once per advance.
- **Tests:**
  - P5 regression with 2 agents and spare capacity.
  - Diamond DAG.
  - `max_concurrent=1` with 3 agents.
- **Acceptance:** No successor job can be claimed while any predecessor target is pending or running. P5 reports "not reproduced".
- **Risks:** Changes the order of existing happy-path tests; `test_runs.py:55-65` may need reordering.
- **Cx:** Med.

**T5 · Single failure transition; bounded compensation**

- **Problem:**
  - Every failed tracked job, including compensation jobs, re-runs `_fail_run`, which loops forever.
  - Compensation runs for steps that never executed.
  - Compensation is marked `done` when it is enqueued.
- **Evidence:** `runs.py:139-141,217-250`; probe P6.
- **Expected:**
  - Exactly one `running→failed` transition (guarded `UPDATE … WHERE status='running'`).
  - Compensation is enqueued once per (run, compensating step, agent), and only for targets that reported a result.
  - Compensation results update compensation state and never re-fail the run.
- **Files:** `server/runs.py`, `tests/test_runs.py`.
- **Deps:** T4.
- **Approach:**
  - Add a `compensations(run_id, step, agent_id, status)` table with a unique key.
  - Branch `on_job_result` on whether the job is a compensation job.
  - Cancel still-queued ordinary jobs of the failed run.
- **Tests:**
  - Failing compensator.
  - Two concurrent failures.
  - A target that never executed.
  - A late ordinary result after the run has failed.
- **Acceptance:** P6 reports "not reproduced". There is exactly one `run_failed` audit event per run, and compensation enqueue counts are bounded.
- **Risks:** Semantics of "executed" when an action may have partial side effects. Document that any reported attempt counts.
- **Cx:** High.

**T6 · Zero-target steps and empty runbooks terminate**

- **Problem:** A step matching no agents stays `pending`, and its run never finishes.
- **Evidence:** `runs.py:97-103,197-205`; probe P7.
- **Expected:** An eligible step with zero targets becomes `done` with zero executions. The run finalizes at a fixed point, including at start.
- **Files:** `server/runs.py`, `server/app.py` (the `/runs` response returns the persisted status), tests.
- **Deps:** T4.
- **Approach:** Add an `_advance_until_stable` loop called from `start_run` and `on_job_result`.
- **Tests:**
  - `steps: []`.
  - Unmatched root step.
  - Unmatched middle step with a matched successor.
  - No enrolled agents.
- **Acceptance:** P7 and P7b report "not reproduced". No phantom queue rows.
- **Risks:** An operator may expect a step with no matching agents to fail rather than succeed. Document the choice.
- **Cx:** Med.

**T7 · Runbook schema validation**

- **Problem:**
  - Malformed runbooks return 500.
  - An unknown selector key (e.g. the typo `tags:` instead of `tag:`) matches every agent.
- **Evidence:** `app.py:143-155`; `orchestrator.py:52-72,125-133`; probe P8.
- **Expected:**
  - A Pydantic model with `extra="forbid"` validates the runbook before graph checks.
  - Errors return 400 with field paths.
  - `targets` allows only `tag`.
- **Files:** `server/orchestrator.py`, `server/app.py` (`/runbooks`), `tests/test_orchestrator.py`.
- **Deps:** none. Serialize the `app.py` edit after M7.
- **Approach:** Add `RunbookModel` / `StepModel`; `parse_runbook` returns the validated model converted to dataclasses.
- **Tests:**
  - Missing fields.
  - Wrong types.
  - The `tags` typo.
  - Valid example `examples/runbooks/disk-health-audit.yaml` still accepted.
  - A rejected spec is not persisted.
- **Acceptance:** P8 returns 400 on all four cases. C4 typo is rejected.
- **Risks:** Rejects runbooks that are accepted today (intended).
- **Cx:** Med.

**T8 · Per-run spec snapshot**

- **Problem:** In-flight runs re-read a runbook definition that may have been replaced.
- **Evidence:** `runs.py:44-48,149,221`.
- **Expected:** `runs.spec` stores the spec accepted at start; scheduling and compensation read only the snapshot.
- **Files:** `server/runs.py`, tests.
- **Deps:** T7.
- **Approach:**
  - Add a column via the same `PRAGMA table_info` migration pattern as M7.
  - Legacy runs fall back to the named spec and are flagged.
- **Tests:**
  - Re-register during an active run.
  - Two runs of the same name with different specs.
- **Acceptance:** Editing a runbook doesn't change any active run.
- **Risks:** A legacy active run has no snapshot.
- **Cx:** Med.

**T9 · Result persistence, attempts, leases**

- **Problem:**
  - Result `data` is dropped.
  - Claimed jobs never expire.
  - The Poller loses results on transport errors.
- **Evidence:** `queue.py:80-85`; `poll.py:23-37`; probe P9.
- **Expected:**
  - `qjobs` gains `result`, `error`, `completed_at`, `attempt`, `lease_expires_at`.
  - Completion is fenced by `attempt`.
  - Expired leases are re-queued, up to a retry cap.
  - Results are readable by viewers.
- **Files:** `server/queue.py`, `server/app.py`, `agent/poll.py`, `server/runs.py`, tests.
- **Deps:** M7, T5 (and T11 for atomicity).
- **Approach:**
  - The claim returns `attempt`, and the result echoes it.
  - A lease sweep runs on each poll.
  - Bound the payload size.
- **Tests:**
  - Payload stored.
  - Stale-attempt result rejected.
  - Expiry and re-queue.
  - Dropped acknowledgement then retry.
- **Acceptance:** P9 reports "not reproduced". A late result from an older attempt cannot overwrite a newer one.
- **Risks:** Re-running actions that are not idempotent. Mark actions as retry-safe.
- **Cx:** High.

**T10 · Working CLI**

- **Problem:** Every subcommand prints "not yet wired" and exits 0, so the agent can't be run.
- **Evidence:** `cli/main.py:19`.
- **Expected:**
  - `shadowgate server` starts the factory app with validated settings.
  - `shadowgate agent` reads its id, server URL and credential from a 0600 config file, loads the builtins only, and runs the Poller.
  - Placeholders exit non-zero.
- **Files:** `cli/main.py`, `agent/poll.py`, `run.sh`, tests.
- **Deps:** M7.
- **Approach:** Keep argparse; inject the uvicorn runner and the Poller so tests can replace them; no external plugin loading until T13.
- **Tests:**
  - Dispatch with monkeypatched `uvicorn.run` and `Poller.run`.
  - Missing credential file exits non-zero.
  - `--version`.
- **Acceptance:** An end-to-end local smoke test works: server, enroll, agent, job, result.
- **Risks:** Secret handling: never pass the credential as an argument.
- **Cx:** Med.

**T23 · Enqueue validation**

- **Problem:** `/jobs` accepts any `agent_id`, so a typo produces a job nobody can ever claim.
- **Evidence:** `app.py:116-124`; `qjobs` has no foreign key (`queue.py:36-42`).
- **Expected:** 404 for an unknown agent.
- **Files:** `server/app.py`, `server/store.py`, tests.
- **Deps:** M7.
- **Approach:** Check that the agent exists before enqueueing.
- **Tests:** unknown agent → 404; known agent → 200.
- **Acceptance:** As tested.
- **Risks:** Minimal.
- **Cx:** Low.

### P2 — Important improvements

**T11 · Transaction boundaries**

- **Problem:**
  - One sqlite connection is shared across the threadpool with no lock.
  - Business operations are split across several commits.
  - The audit log is written outside the database.
- **Evidence:** `store.py:24`; `runs.py:108-122`; sqlite3 docs on `check_same_thread`.
- **Expected:** A store-wide `RLock` or per-operation connections; one transaction per business operation; no nested helper commits.
- **Files:** `store.py`, `queue.py`, `runs.py`, `audit.py`.
- **Deps:** M7.
- **Approach:** A unit-of-work context manager; helpers take a connection or cursor and don't commit.
- **Tests:**
  - Inject a failure between the old commit points.
  - Multithreaded `TestClient` load.
- **Acceptance:** No orphan jobs, no partial enrollments, no `cannot start a transaction` errors.
- **Risks:** Wide refactor; deadlocks if the lock is held during audit file I/O.
- **Cx:** High.

**T12 · Audit integrity and performance**

- **Problem:**
  - Deleting the newest entries goes undetected.
  - Concurrent appends can fork the chain.
  - Each append is O(n).
- **Evidence:** `audit.py:35-76`; probe P10.
- **Expected:**
  - A single serialized writer with the head cached.
  - A periodic signed head checkpoint stored separately.
  - `verify` reports how far it verified, and any corruption.
- **Files:** `server/audit.py`, `server/app.py` (`/audit`), tests.
- **Deps:** T11.
- **Approach:** A lock plus head state recovered at startup; checkpoints signed with the org ed25519 key.
- **Tests:**
  - 8-thread concurrent appends.
  - Tail, middle and reorder deletion.
  - A corrupt line.
- **Acceptance:** P10 reports "not reproduced" up to the latest checkpoint.
- **Risks:** Truncation after the last checkpoint is still undetectable. Document it.
- **Cx:** High.

**T13 · Artifact-bound plugin verification**

- **Problem:**
  - A signed manifest isn't bound to the package's code.
  - The gate is optional and never called.
- **Evidence:** `gate.py:47-57`; `loader.py:20-31`; gate probe.
- **Expected:**
  - The manifest signs the distribution name, version, entry points, and a sha256 of each installed file.
  - Verification happens before `ep.load()`.
  - The gate is mandatory and wired into the agent.
- **Files:** `crypto/signing.py`, `plugins/gate.py`, `plugins/loader.py`, `cli/main.py`, tests.
- **Deps:** T10.
- **Approach:** A versioned manifest schema; remove the default `allow=None`.
- **Tests:**
  - Unsigned manifest.
  - Tampered manifest.
  - **Transplanted** manifest.
  - Modified file.
  - Extra module.
  - Changed entry point.
- **Acceptance:** The gate probe returns False. Rejected plugins never reach `ep.load`.
- **Risks:** Packaging layouts (wheels vs editable installs).
- **Cx:** High.

**T14 · Transport identity (OD4)**

- **Problem:** The docs promise mTLS but there is no TLS at all.
- **Evidence:** `crypto/mtls.py` is unused; `run.sh:21`. Per the Uvicorn docs, its client-cert requirement defaults to `CERT_NONE`, and ASGI peer-cert exposure is not guaranteed.
- **Expected:**
  - **Option A:** server-authenticated HTTPS plus T2 agent tokens; mTLS claims removed.
  - **Option B:** mTLS at a TLS-terminating proxy, which forwards a verified identity bound to `agents.cert_fingerprint`.
- **Files:** `crypto/mtls.py`, `agent/poll.py`, docs, config.
- **Deps:** M7.
- **Approach:** Per decision. `require_agent` is the single place to change.
- **Tests:**
  - Plaintext rejected for non-loopback.
  - Untrusted server cert rejected.
- **Acceptance:** The docs match the delivered transport.
- **Risks:** Deployment complexity.
- **Cx:** Med.

**T15 · Paths and CWD side effects**

- **Problem:** `data_dir` doesn't relocate the database or audit log; relative paths depend on the working directory.
- **Evidence:** `config.py:9-15`.
- **Expected:** Default paths resolve under `data_dir`; explicit absolute paths are honored.
- **Files:** `config.py`, `store.py`, tests.
- **Deps:** T1.
- **Approach:** A Pydantic `model_validator` derives the paths.
- **Tests:**
  - Custom `data_dir`.
  - Read-only CWD.
  - Legacy CWD database detected and warned about.
- **Acceptance:** Starting from any directory uses the same data.
- **Risks:** Existing `./shadowgate.db` is orphaned; warn about it.
- **Cx:** Med.

**T16 · Builtin action hardening**

- **Problem:**
  - `file_fetch` reads the whole file and accepts any path.
  - `service_status` always reports `ok`.
  - `disk_health` takes any path and can divide by zero.
- **Evidence:** `plugins/builtin/*.py`.
- **Expected:**
  - Configured allowed roots.
  - Bounded reads.
  - Unit names validated.
  - Errors distinguished from "inactive".
- **Files:** `plugins/builtin/*`, `agent/executor.py`, tests.
- **Deps:** none.
- **Approach:** A shared param validation helper; `open()` plus `read(limit)`.
- **Tests:**
  - Boundary limits.
  - Escape via symlink.
  - Mocked subprocess outcomes.
- **Acceptance:** As tested.
- **Risks:** Behavior change for current callers.
- **Cx:** Med.

**T17 · Documentation truth sweep**

- **Problem:** README, architecture and threat model claim features that don't exist.
- **Evidence:** Assessment §6.
- **Expected:** Every claim matches the delivered code; deferred items are labelled.
- **Files:** `README.md`, `docs/*.md`, the `store.py` docstring.
- **Deps:** after T10, T13, T14. Small contract docs ship with each task.
- **Approach:** Doc review against the tracker.
- **Tests:** Run the quickstart commands as a local smoke test.
- **Acceptance:** No statement contradicts the code.
- **Risks:** none.
- **Cx:** Med.

**T24 · Credential rotation and revocation**

- **Problem:** After M7 a leaked agent credential can't be revoked without editing the database by hand.
- **Evidence:** Independent review of the T2 plan.
- **Expected:** Admin `POST /agents/{id}/revoke` sets the hash to NULL and audits it; re-provisioning uses a bound token (OD1).
- **Files:** `app.py`, `store.py`, tests.
- **Deps:** M7.
- **Approach:** A conditional update plus an audit event.
- **Tests:** Revoke → 401 on poll; bound re-enroll works.
- **Acceptance:** As tested.
- **Risks:** none significant.
- **Cx:** Med.

### P3 — Optional enhancements

**T18 · Dead code and dependencies**

- **Problem:** `server/models.py` is unused and has a conflicting schema. Four dependencies are unused (SQLAlchemy, aiosqlite, itsdangerous, python-multipart).
- **Evidence:** `models.py`; `pyproject.toml:9-22`.
- **Expected:** Removed; Starlette declared directly or imported via FastAPI.
- **Files:** `models.py`, `pyproject.toml`, `uv.lock`.
- **Deps:** none.
- **Approach:** Delete and re-lock.
- **Tests:** Clean wheel install, then the suite.
- **Acceptance:** Green, with smaller dependencies.
- **Risks:** Breaks any external import of `models`.
- **Cx:** Low.

**T19 · Logging**

- **Problem:** There is no logging anywhere, and exceptions are swallowed.
- **Evidence:** `grep logging src` finds nothing.
- **Expected:** Standard loggers; startup mode, auth failures and recovery problems are logged; secrets redacted.
- **Files:** `app.py`, `poll.py`, `executor.py`, `runs.py`.
- **Deps:** M7.
- **Approach:** A module logger per file, configured in the CLI.
- **Tests:** `caplog` checks for redaction.
- **Acceptance:** No secret appears in logs.
- **Risks:** Low.
- **Cx:** Med.

**T20 · Test infrastructure and CI**

- **Problem:** The fixture is copied four times; tests aren't type-checked; CI has no `--frozen` and no coverage.
- **Evidence:** `tests/*`; `ci.yml`.
- **Expected:** `conftest.py` (lands in M7); mypy covers tests; `uv sync --frozen`; coverage reported.
- **Files:** `tests/conftest.py`, `pyproject.toml`, `ci.yml`.
- **Deps:** none.
- **Approach:** Incremental.
- **Tests:** CI green from a fresh checkout.
- **Acceptance:** As described.
- **Risks:** none.
- **Cx:** Med.

**T21 · Dashboard assets**

- **Problem:** HTMX is loaded from unpkg without SRI and never used; `web/static` is empty and not mounted.
- **Evidence:** `base.html:6`.
- **Expected:** The script is removed and the static claim dropped.
- **Files:** `templates/base.html`, `README.md`.
- **Deps:** T3.
- **Approach:** Deletion.
- **Tests:** Pages render under viewer auth with no external script.
- **Acceptance:** As tested.
- **Risks:** none.
- **Cx:** Low.

**T22 · Rate limiter and long-poll**

- **Problem:** The rate limiter's memory grows without bound and 429s carry no Retry-After; polling is short-poll.
- **Evidence:** `app.py:84-93`; `poll.py:30-37`.
- **Expected:**
  - Bounded keys, with Retry-After on 429.
  - Optional capped wait on poll.
- **Files:** `app.py`, `poll.py`, `config.py`.
- **Deps:** T9, T11.
- **Approach:** An LRU-bounded window; the wait happens outside the database transaction.
- **Tests:**
  - Key churn.
  - 429 includes Retry-After.
  - Wait and cancel.
- **Acceptance:** As tested.
- **Risks:** Threadpool exhaustion from long waits.
- **Cx:** High.

---

## 2. First task: M7 trust boundary (T1 + T2 + T3), detailed plan

### Why this first

1. **Everything else depends on it.** Job ownership, result integrity, run transitions, compensation triggers and audit attribution all assume the caller is known. Today nobody is authenticated: S1 on agent routes, S2 and S3 on operator routes.
2. **It has to ship as one change set.** Independent review showed that shipping T2 without T1 and T3 can be bypassed end to end in the default config (anonymous `/tokens` → `/enroll` → `/jobs`). Shipping T1 without T2 still leaves `/agent/*` anonymous.
3. **Fixing the run engine first would protect nothing.** T4–T6 would only produce correct state transitions that anyone can still forge.
4. **It is contained.** It touches 6 source files and 6 test files, needs no new dependencies (stdlib `secrets`, `hashlib`, `hmac`), and is fully testable with `TestClient`.

### Order of work inside M7 (one owner per file at a time)

T1 → T2 → T3. All three edit `server/app.py`, so they are serial edits by one implementer.

### T1 — Fail-closed operator configuration

1. **`config.py`**
   - `api_tokens_json: str = Field("", validation_alias=AliasChoices("SHADOWGATE_API_TOKENS_JSON", "SHADOWGATE_API_TOKENS"))`.
   - Use full names; with an alias, pydantic-settings does not apply `env_prefix` (verified against the pydantic-settings docs).
   - Add `populate_by_name=True` so `Settings(api_tokens_json=…)` in tests still works.
2. **`app.py`: `_parse_token_roles(settings) -> dict[str, str]`**
   - `json.loads`; require a dict with non-blank `str` keys and values in `{viewer, operator, admin}`.
   - Otherwise raise `ValueError` without echoing token values.
   - An empty map is allowed only if `settings.insecure_dev`; emit `warnings.warn` / logging.
   - `create_app` calls it **before** creating any files.
3. **Remove the module-level `app = create_app()`** at `app.py:223`.
   - `run.sh` uses `uvicorn --factory shadowgate.server.app:create_app`.
   - `run.sh` exports `SHADOWGATE_API_TOKENS_JSON` (OD3: keep the loopback dev tokens).
4. **Agent authentication stays enforced** even in `insecure_dev`.

### T2 — Agent identity and job ownership

**Contract**

| Element | Decision |
|---|---|
| **Credential** | `secrets.token_urlsafe(32)` (256 bits), returned once as `agent_token`. The DB stores `sha256(token)` hex in `agents.secret_hash`, with a unique index (SQLite allows multiple NULLs). No KDF: the value is high-entropy and random, not a password (Python `hashlib`/`secrets` docs). |
| **Header** | `X-ShadowGate-Agent-Token`. Operator `Authorization: Bearer` never satisfies agent auth, and the agent header never satisfies operator auth. |
| **Owner** | `qjobs.agent_id`, with no new column. Claims are already scoped to it. T9 adds `attempt` for fencing. |

**Enrollment tokens and OD1**

- `POST /tokens` (admin) accepts an optional body `{"agent_id": "..."}` and stores it in the existing `enroll_tokens.agent_id` column at mint time.
- **Unbound token:** can only **insert** a new agent. If the id exists → 409.
- **Bound token:** the request `agent_id` must equal the bound id, otherwise 403. Then:
  - id absent → insert;
  - id present with `secret_hash IS NULL` (legacy) → `UPDATE … WHERE id=? AND secret_hash IS NULL`, tags unchanged unless supplied;
  - id has a credential → 409.

**`/enroll` (`require_role("admin")` removed; rate limit kept)**

- Runs `Store.enroll_agent(agent_id, token, tags) -> EnrollOutcome` on a **dedicated short-lived connection**: `sqlite3.connect(path, timeout=5)`, `BEGIN IMMEDIATE`, then commit or rollback, then close.
- Order inside the transaction:
  1. Validate and burn the token (`UPDATE … WHERE token=? AND burned_at IS NULL AND expires_at>?`). On failure → `invalid_token`, **403**, checked before any id lookup so nothing about agent existence leaks.
  2. Check the binding.
  3. Insert, or conditionally update, the agent.
  4. On conflict → roll back, so the token is **not** burned → **409**.
- Success → 200 `{status, agent_id, agent_token}`, with `Cache-Control: no-store`.
- Audit `agent_enrolled` with detail `{"tags", "bound": bool}`. Never include the secret.
- The audit write happens after commit.

**Store changes**

- `PRAGMA busy_timeout` moves before `_setup()`.
- `CREATE TABLE agents` gains `secret_hash TEXT`.
- Migration: if `PRAGMA table_info(agents)` lacks the column → `ALTER TABLE … ADD COLUMN`, create the index, commit.
- New `authenticate_agent(token) -> str | None`: look up by sha256 digest.
- `upsert_agent` is removed; its only caller was `/enroll`.

**`require_agent` dependency**

- Missing, empty, or unknown header → 401 `{"detail": "invalid agent credential"}`.
- No audit entry on success, so the exact event list asserted at `test_server.py:52` is unchanged.

**`/agent/poll`**

- The body is optional and `PollRequest.agent_id` is removed (Pydantic ignores unknown fields, so old bodies still parse).
- Claims via `claim_next(agent_id=<authenticated>)`.
- The audit actor is the authenticated id.

**`SqlQueue.claim_next(agent_id: str)`**

- The scoped branch is the only one; the unscoped `agent_id=None` branch is **deleted**.

**`SqlQueue.complete(job_id, *, agent_id, success, data) -> CompletionOutcome`**

- The enum values are `accepted`, `duplicate`, `not_found` and `conflict`. The name avoids clashing with `ResultRequest.ok`.
- First: `UPDATE qjobs SET status=? WHERE id=? AND agent_id=? AND status='running'`. rowcount 1 → `accepted`.
- Otherwise read `agent_id, status` for that id:
  - missing, or another owner → `not_found`;
  - own job, terminal, same outcome → `duplicate`;
  - own job, terminal, different outcome, or still `queued` → `conflict`.

**`/agent/result`**

| Outcome | HTTP | Side effects |
|---|---|---|
| `accepted` | 200 `recorded` | Audit `job_completed` (actor = agent), then `engine.on_job_result` |
| `duplicate` | 200 `duplicate` | None |
| `not_found` | 404 | None. Unknown and foreign jobs return the same code. |
| `conflict` | 409 | None |

Rejected results get no audit entry in M7. An audit event for rejected results is deferred to T19/T12 to avoid audit volume on the O(n) appender.

**`agent/poll.py`**

- `Poller(executor, server_url, agent_token, poll_interval=1.0)`, keyword `agent_token` required.
- `httpx.Client(headers={"X-ShadowGate-Agent-Token": …})`.
- The poll body is `{}`.
- Check the result response:
  - 200 → done;
  - 401/403 → raise `AgentAuthError`, and `run()` stops;
  - other errors → keep the result and retry the POST with backoff before polling again.

**No changes needed:** `server/runs.py`, which only sees accepted results; `pyproject.toml`, which needs no new dependencies.

### T3 — Route authorization

- Use `APIRouter(dependencies=[Depends(require_role("viewer"))])` for all read routes: `/agents`, `/jobs`, `/runs/{id}`, `/audit`, `/ui*`. Keep explicit higher roles on mutations.
- Public routes: `/healthz` and `/` (redirect only).
- `/enroll` is token-authorized; `/agent/*` is agent-authorized.
- `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)` unless `insecure_dev`.
- **OD2:** `require_role` also accepts `Authorization: Basic` where the password is a configured token. On `/ui*` only, a 401 response carries `WWW-Authenticate: Basic realm="shadowgate"` so the browser prompts.
- The route inventory test enumerates `app.routes` so new routes are covered automatically.

### Files (single owner during M7)

| File | Change |
|---|---|
| `src/shadowgate/config.py` | Token alias, `populate_by_name` |
| `src/shadowgate/server/app.py` | Token parsing, factory, `require_agent`, `/tokens`, `/enroll`, `/agent/*`, routers, docs off, Basic auth on `/ui` |
| `src/shadowgate/server/store.py` | Migration, `enroll_agent`, `authenticate_agent`, `mint_token(agent_id=None)`, busy_timeout order |
| `src/shadowgate/server/queue.py` | Scoped-only `claim_next`; `complete` returns an outcome |
| `src/shadowgate/agent/poll.py` | Header, response handling, `AgentAuthError` |
| `run.sh` | Correct env var, `--factory` |
| `tests/conftest.py` (new) | `settings`/`client` fixtures, `admin_h`/`op_h`/`view_h`, `enroll()` → token |
| `tests/test_agent_auth.py` (new) | T2 cases |
| `tests/test_config_auth.py` (new) | T1 cases |
| `tests/test_auth.py` | T3 route inventory, cross-domain credential cases |
| `tests/test_server.py`, `tests/test_runs.py`, `tests/test_queue.py` | Adapt to credentials and the new signatures |
| `README.md`, `docs/threat-model.md`, `docs/architecture.md` | Env var, enroll response, agent header, factory launch; state that agent auth depends on fail-closed operator auth |

### Tests and validation procedure

**Existing tests that change** (independent plan review; 5 of 17 would otherwise fail):

- `test_server.py::test_job_lifecycle_and_audit` and `::test_poll_only_claims_own_jobs`: send the agent header; keep the exact event list.
- `test_runs.py::_enroll`: returns the token. `::test_run_fanout_ordering_and_audit` and `::test_failure_triggers_compensation`: send the agent header.
- `test_queue.py::test_concurrent_claim_exactly_once`: one agent id per worker (or a shared id with scoped claims); `complete(..., agent_id=…)`; add a wrong-owner check.
- Fixtures that relied on open mode set `insecure_dev=True` explicitly.

**New tests, T1** (`tests/test_config_auth.py`)

| ID | Test |
|---|---|
| T1-a | invalid JSON → `create_app` raises |
| T1-b | `'["a"]'` and `'{"t":"root"}'` → raise |
| T1-c | empty map with `insecure_dev=False` → raises; with `True` → starts and warns |
| T1-d | env `SHADOWGATE_API_TOKENS_JSON` → RBAC on; anonymous `POST /tokens` → 401 |
| T1-e | env alias `SHADOWGATE_API_TOKENS` → same result |
| T1-f | importing `shadowgate.server.app` in an empty temp CWD creates no files |

**New tests, T2** (`tests/test_agent_auth.py`)

| ID | Test |
|---|---|
| T2-a | enroll with a valid token and no bearer → 200 plus `agent_token`; `Cache-Control: no-store` |
| T2-b | the database stores `sha256(token)`; the plaintext appears in neither the database file nor `audit.log` |
| T2-c | re-enroll an existing credentialed id → 409; that token is still unburned and usable for a new id |
| T2-d | garbage token for an existing id → 403, not 409 (no existence oracle) |
| T2-e | bound token used with a different id → 403 |
| T2-f | legacy migration: old-schema DB with one agent → `Store()` adds the column; the agent gets 401 on poll; a bound token reclaims it; an unbound token → 409 |
| T2-g | two concurrent enrolls for the same id (threads) → exactly one 200 and one 409 |
| T2-h | poll or result without a header → 401; no `job_claimed` / `job_completed` audit entries |
| T2-i | agent B's credential polls → never receives A's job; A's job stays `queued` |
| T2-j | B posts a result for A's running job → 404; status still `running`; no audit entry |
| T2-k | forged failure by B for A's runbook job → run still `running`; no `compensation_enqueued` |
| T2-l | A posts a result twice with the same `ok` → 200 `recorded` then 200 `duplicate`; exactly one `job_completed` |
| T2-m | A posts `ok:true` then `ok:false` → 409; status stays `done` |
| T2-n | result for an unknown job id → 404; audit count unchanged |
| T2-o | operator bearer used as the agent header → 401; agent token used as the operator bearer → 401 |
| T2-p | Poller with `httpx.MockTransport`: sends the header; treats `duplicate` as success; raises `AgentAuthError` on 401; retries the result after a 500 (no network) |

**New tests, T3** (`tests/test_auth.py`)

| ID | Test |
|---|---|
| T3-a | parametrized over `app.routes` with RBAC configured: everything except `/healthz`, `/`, `/enroll` and `/agent/*` → 401 without credentials |
| T3-b | viewer can GET all reads; viewer → 403 on `POST /jobs`, `/runbooks`, `/tokens`; operator → 403 on `/tokens`, `/runbooks` |
| T3-c | `/ui` with Basic `:<viewer-token>` → 200; anonymous → 401 with `WWW-Authenticate: Basic` |
| T3-d | `/docs` and `/openapi.json` → 404 when not `insecure_dev` |

**Validation procedure** (coordinator; no installs into the repo's `.venv`)

1. `git stash list` and `git status` show no unrelated changes. Record the baseline: 17 passed.
2. Write the new failing tests first, then run them on unmodified `b9f2183`. They must fail for the stated reason; record the output.
3. Apply T1, then T2, then T3. Run the full suite after each.
4. `ruff check src tests` and `mypy` (strict) are clean, run from the isolated venv.
5. Re-run the assessment probes for P1, P2, P3a–d, P4 and P11 (now covered by tests; see the probe table in the assessment). They must report "not reproduced"; P5–P10 are unchanged (later tasks).
6. Smoke test against a local loopback server:
   - `run.sh`;
   - anonymous `/tokens` → 401;
   - admin mints a token, enroll, use the agent token;
   - operator enqueues a job;
   - poll and result with the header;
   - `/audit?verify=true` → `verified: true`.
7. An independent reviewer checks the diff. Findings are resolved or recorded here.

---

## 3. Working practice

M7 was built with a few rules that are worth keeping for later tasks:

| Role | Responsibility | Writes |
|---|---|---|
| Coordinator | Sequencing, running the validation steps, keeping this tracker | `docs/tracker.md` |
| Implementation | Source changes, in the order T1 → T2 → T3 | `src/shadowgate/**`, `run.sh` |
| Tests | New and adapted tests, written **before** the source changes | `tests/**` |
| Documentation | Contract docs, after the code freeze | `README.md`, `docs/architecture.md`, `docs/threat-model.md` |
| Independent review | Plan review before coding; diff review for regressions and maintainability | read-only |
| Reference research | Checking library behavior against official documentation | read-only |

**Rules:**
- One writer per file at a time.
- Tests first: new tests must fail on the baseline for the stated reason.
- Every finding needs evidence: an executed check, or a `path:line` citation.
- The order is: tests, confirm they fail on the baseline, implementation, full validation, docs, independent review, tracker update.

---

## 4. Test and acceptance checklist: M7

**T1**

- [ ] With default env, `run.sh` gives anonymous `POST /tokens` → 401.
- [ ] Invalid, ill-typed, or unknown-role token config makes startup fail with a clear error that contains no secrets.
- [ ] An empty token map starts only with `insecure_dev=true`, and logs a warning.
- [ ] Importing `shadowgate.server.app` creates no files.

**T2**

- [ ] `/enroll` works with a valid one-time token and no bearer. It returns `agent_token` once, with `no-store`.
- [ ] Only the sha256 of the token is stored. The plaintext is absent from the database and the audit log.
- [ ] Credentialed id → 409 with the token unburned. Invalid token → 403 regardless of id. A bound token with the wrong id → 403.
- [ ] Legacy database migrates. Legacy agents get 401 until a bound token reclaims them. Unbound tokens cannot reclaim.
- [ ] The concurrent same-id enroll race yields exactly one success.
- [ ] `/agent/poll` and `/agent/result` return 401 without a valid agent header. Operator and agent credentials are not interchangeable.
- [ ] No agent can claim, complete, or fail another agent's job (404, state unchanged, no audit entry, no run effect).
- [ ] A same-owner identical retry → 200 `duplicate` with no side effects. A conflicting retry → 409. Unknown job → 404.
- [ ] The Poller sends the header, handles `duplicate`, stops on 401/403, and retries the result after transient errors.

**T3**

- [ ] Every route except `/healthz`, `/`, `/enroll` and `/agent/*` returns 401 without credentials (route-inventory test).
- [ ] Role boundaries hold: viewer < operator < admin.
- [ ] The dashboard is reachable in a browser via the Basic prompt with a viewer token.
- [ ] `/docs` and `/openapi.json` are disabled outside `insecure_dev`.

**Change set**

- [ ] P1, P2, P3a–d, P4 and P11 report "not reproduced". P5–P10 are unchanged and tracked to T4–T12.
- [ ] Full suite green (17 existing tests, adapted, plus new), ruff clean, `mypy --strict` clean.
- [ ] Docs updated: env var, enroll contract, agent header, factory launch.

---

## 5. Definition of Done (every task)

1. **Scope:** only the files listed for the task changed. No unrelated edits. No writes to the repo's `.venv` or lockfile unless the task says so.
2. **Test first:** a regression test fails on the pre-change commit for the cited reason (finding or probe ID) and passes afterwards.
3. **Negative cases:** at least one negative and one boundary case. Assertions check the HTTP status, the database state, and the exact audit events, not just "no exception".
4. **Existing tests:** adapted where the contract intentionally changed, never deleted to make the suite pass.
5. **Green:** the full pytest suite, `ruff check src tests`, and strict `mypy` pass in a venv built with `uv sync --frozen --extra dev`.
6. **Security hygiene:** no secret in logs, audit details, exception messages, or URLs. New routes have an explicit auth decision covered by the route-inventory test.
7. **Migration:** any schema change works on both a fresh and a pre-existing database, with a test.
8. **Docs:** any changed contract (env var, endpoint, status code, header, schema) is documented in the same change set.
9. **Review:** an independent review is complete. Blocking findings are fixed; others are recorded in this tracker.
10. **Tracker:** the status moves to `Done` with a note of the evidence (test names, probe results). Nothing is committed or pushed without the owner's explicit instruction.

---

## 7. M7 implementation record (2026-11-30)

**Status:** implemented and verified in the working tree on top of `b9f2183`. **Not committed.**

### Files

**Modified**
- `src/shadowgate/config.py`
- `src/shadowgate/server/app.py`
- `src/shadowgate/server/store.py`
- `src/shadowgate/server/queue.py`
- `src/shadowgate/agent/poll.py`
- `run.sh`
- `tests/test_auth.py`, `tests/test_server.py`, `tests/test_runs.py`, `tests/test_queue.py`
- `README.md`, `docs/architecture.md`, `docs/threat-model.md`

**New**
- `tests/conftest.py`
- `tests/test_agent_auth.py`
- `tests/test_config_auth.py`

### Evidence (Verified, run in an isolated venv built with `uv sync --frozen --extra dev`)

| Check | Result |
|---|---|
| pytest | **61 passed** (baseline 17; 7 warnings = the intended `insecure_dev` warning plus the upstream Starlette/httpx deprecation) |
| `ruff check src tests` | clean |
| `mypy --strict` | clean (32 files) |
| `bash -n run.sh` | ok |
| Test-first check | New tests copied onto a pristine `b9f2183` source tree. **T1:** 5 of 6 fail; T1-d passes on both, as a regression guard for the already-correct variable name. **T2:** the module can't import on the baseline (`AgentAuthError` doesn't exist). **T3:** a, c and d fail; b passes on both, as a guard for existing role boundaries. The 5 adapted legacy tests fail on the baseline. |
| Probes | M7 re-run of the trust-boundary probes: **18/18 "not reproduced"** (P1, P2, P2b, P3a/a′, P3b/b′/b″, P3c, P3d ×7, P4, P11). The same behaviors are pinned by the T1–T3 tests. |
| Smoke test | Real Uvicorn `--factory` server on 127.0.0.1. Anonymous `/tokens` → 401 · enroll → `agent_token` with `Cache-Control: no-store` · poll and result with the agent header → `recorded`, then `duplicate` on retry · anonymous `/ui` → 401 with `WWW-Authenticate: Basic` · Basic with viewer token → 200 · `/audit?verify=true` → `True` · only the SHA-256 is stored · startup with invalid token JSON → exit 1 |

### Review

- **Architecture review:** architecturally consistent. Agent auth is isolated in `require_agent` and `Store.authenticate_agent`, ready for T14.
- **Independent review (first pass):** GO, with 1 blocking finding.
  - **F1, fixed:** the Poller's handling of 200 and non-JSON responses.
  - **Also fixed:** F4 (reclaim preserves tags), F6 (`:` and whitespace in token keys rejected), F9–F11 (non-vacuous tests), docs drift, and the `{}` mint.
  - The strengthened T3-a test exposed that FastAPI 0.142 nests included routers (`_IncludedRouter`). The original inventory test had never covered the read routes; it now walks them recursively.
- **Independent review (second pass):** all fixes confirmed, no new blocking issue.
  - **Obs. 1, fixed:** the reclaim audit entry now records the stored tags and `reclaimed`.
  - **Obs. 3, fixed:** a malformed `job` from the server is ignored instead of crashing the Poller.

### Known limitations and follow-ups (not fixed in M7)

| # | Item | Goes to |
|---|---|---|
| F2 | If the audit append fails after the enrollment commit, the caller gets a 500 and the one-time secret is lost. The id is then credentialed but unrecoverable. | T11 / T12 (+ T24) |
| F3 | `db_path=":memory:"` breaks enrollment, because enrollment opens a second connection. | T15 |
| F5 | No rotation or revocation of agent credentials. | T24 |
| F7 | No minimum operator-token length (conflicts with the OD3 dev tokens). | T1 follow-up, decide with OD3 |
| F8 | Operator tokens are compared with a dict lookup, not in constant time. | T19 / T1 follow-up |
| R-obs 2 | `poll_once` returns `True` while a failed result is still pending. | T9 |
| R-obs 4 | Non-401/403 4xx results are dropped, including transient 408/429. | T9 / T22 |
| Engine gap | If `engine.on_job_result` raises after the job is marked terminal, a retried result returns `duplicate` and the run never advances. Pre-existing; now more visible. | T4 / T5 / T11 |
| Lifecycle | The shared Store connection is never closed (ResourceWarning in tests). Pre-existing. | T15 |
| Transport | Agent tokens travel as bearer secrets over plain HTTP outside loopback. | T14 (OD4) |

### Acceptance checklist (§4)

All items are met and verified by the tests above.

**T1**
- Anonymous `/tokens` → 401 with the `run.sh` defaults. (smoke test, T1-d/e)
- Invalid, ill-typed, unknown-role, or blank/colon/space token keys abort startup. (T1-a/b, smoke test)
- An empty map runs only with `insecure_dev`, and warns. (T1-c)
- Importing the module creates no files. (T1-f)

**T2**
- `agent_token` is returned once, with `no-store`. (T2-a)
- Only the hash is stored; it is absent from the DB, WAL and audit log. (T2-b)
- 409 leaves the token unburned; invalid token → 403 before any id lookup; bound token with the wrong id → 403. (T2-c/d/e)
- Legacy migration and bound reclaim; unbound tokens cannot reclaim; tags are preserved. (T2-f)
- Enrollment races (unbound and bound) yield exactly one winner. (T2-g/g2)
- Agent routes require a credential; operator and agent credentials aren't interchangeable. (T2-h/o)
- No cross-agent claim, completion, or run failure. (T2-i/j/k)
- Duplicate result → 200 `duplicate`; conflicting result → 409; unknown job → 404. (T2-l/m/n)
- Poller behavior. (T2-p)
- Expired token → 403; `{}` mint works; malformed result → 422. (T2-q/r/s)

**T3**
- The route inventory, including nested routers, returns 401 everywhere expected. (T3-a)
- Role boundaries hold. (T3-b)
- Basic auth on the dashboard, with the challenge header. (T3-c)
- Docs are disabled outside `insecure_dev`. (T3-d)

**Change set**
- Probes are fixed. Suite, ruff and mypy are green. Docs are updated.

## 8. M7 verification record: Phase 4 (2026-11-30)

**Status: PASS WITH ISSUES.**
- Every M7 acceptance item (§4) passes, and no security-boundary bypass was found.
- One M7-introduced **High** reliability defect (V1) and three Medium issues (V2–V4) remain. They are non-blocking for a commit, because no runnable agent ships yet (T10).
- They **must** be fixed before any multi-agent deployment.
- Two pre-existing High defects (E1, E2) were confirmed with stronger evidence. Their priority should rise.

### Scope verified

| Item | Detail |
|---|---|
| **Base** | `b9f2183` plus the uncommitted working tree |
| **Changed (tracked)** | 13 files: `README.md`, `docs/architecture.md`, `docs/threat-model.md`, `run.sh`, `src/shadowgate/{agent/poll.py, config.py, server/app.py, server/queue.py, server/store.py}`, `tests/{test_auth, test_queue, test_runs, test_server}.py` |
| **New (untracked)** | `tests/{conftest, test_agent_auth, test_config_auth}.py`, `docs/tracker.md`, `docs/assessment-2026-11-30.md` |
| **Unchanged** | `pyproject.toml`, `uv.lock`, `.github/` (no dependency or CI changes) |
| **Integrity** | The repo tree's SHA-256 snapshot was identical before and after verification. No reviewer modified the repo. |

### Test and check execution (all Verified, i.e. actually executed)

| Check | Result |
|---|---|
| pytest, scratch venv, 3 consecutive runs (test review) | 61 passed ×3. No flakiness. 61 collected. |
| **CI-equivalent in a clean copy** (`uv sync --frozen --extra dev`, then `uv run ruff check src tests`, `uv run mypy`, `uv run pytest -q`) | ruff clean · mypy clean (30 files) · **61 passed** |
| **`bash run.sh --check`** (the project's documented check command) | **6 failed, 55 passed** → V2 |
| mypy in the repo | clean, 32 files. The extra 2 are pre-existing empty dirs `server/api` and `web/static` (from 2026-10-04), counted as namespace packages. Informational. |
| Mutation testing on a copy (test review) | 9/10 mutants killed. M9 survived (the `WWW-Authenticate` scope isn't pinned by any test). |
| `run.sh` launch plus the README quickstart, verbatim, in the clean copy | All steps OK: anonymous `/tokens` 401; enroll gives `agent_token`; operator job; agent poll; lowercase header accepted; Basic `/ui` 200; `/` → 307 `/ui`. `uv.lock` unchanged. |
| Regression comparison against `b9f2183` (independent review, identical scripts on both trees) | Runbook, compensation, dashboard HTML (byte-identical), audit verify, rate limit, and response shapes are unchanged for authorized callers. Only the documented contract changes differ. |
| Python 3.12 (the CI version) | **Not executed.** No 3.12 interpreter locally. Documentation research confirmed and syntax review that no 3.13-only API is used (`StrEnum` exists since 3.11). |

### Acceptance criteria (§4)

All T1, T2 and T3 items PASS. The test review mapped each item to its tests:

| Test IDs | Covers |
|---|---|
| T1-a…f | Fail-closed config |
| T2-a…s, incl. g2 | Enrollment, credentials, ownership, Poller |
| T3-a…d | Route authorization |

The change-set items also pass: probes 18/18 (§7), suite, ruff, mypy, docs.

**Coverage gaps (Low):**
- Basic auth is tested only on `/ui`.
- The `run.sh` default path is untested.
- Settings source precedence (initializer > environment > `.env`) is not pinned by a test.

### Findings introduced by M7 (require source or test changes, so **not fixed; awaiting approval**)

**V1 · High · Verified: valid agents get spurious 401s under concurrent load, and the Poller then stops permanently.**

| | |
|---|---|
| **Where** | `server/store.py:113-116` (`authenticate_agent` on the shared `Store._conn`); `agent/poll.py` (`AgentAuthError` ends `run()`) |
| **Repro** | 5 enrolled agents, 40 jobs, 5 threads concurrently `POST /agent/poll` with **valid** tokens. `401 {"detail":"invalid agent credential"}` appeared in 3 of 6 runs. The same tokens all returned 200 when used sequentially afterwards. Reproduce: one `TestClient` app with RBAC on; enroll 5 agents; queue 8 jobs each; poll concurrently from 5 threads with each agent's own token; count 401 responses. |
| **Expected** | A valid credential is always accepted. |
| **Actual** | A transient race on the shared connection (E1) returns `None` from the lookup. The client treats that 401 as fatal, so a healthy agent would shut down for good. |
| **Correction** | Primary: serialize or isolate shared-connection access (T11 core: a store-wide lock, or per-thread connections). Defense in depth: the Poller should retry 401 with backoff a bounded number of times before giving up. |
| **Severity note** | Latent today: no runnable agent ships until T10. It must be fixed before T10. |

**V2 · Medium · Verified: the test suite isn't isolated from the environment, so `run.sh --check` fails.**

| | |
|---|---|
| **Where** | `tests/conftest.py` (`open_client`), `tests/test_server.py`, `tests/test_runs.py`, `tests/test_agent_auth.py::test_t2f_legacy_db_migration_and_reclaim` |
| **Repro** | Run the suite with `SHADOWGATE_API_TOKENS_JSON` set, or the legacy `SHADOWGATE_API_TOKENS` set, or a `.env` file in the working directory, or via `run.sh --check` → 6 failed (`KeyError: 'token'`). |
| **Expected** | Tests are deterministic regardless of the developer's environment. |
| **Actual** | Open-mode fixtures don't pin `api_tokens_json`, so they inherit environment tokens. Source precedence is correct: an explicit `Settings(api_tokens_json="")` beats the environment (Verified). |
| **Why it's new** | On the baseline, `run.sh` exported a variable name the app ignored. |
| **Correction** | An autouse conftest fixture that deletes `SHADOWGATE_*` env vars and changes into `tmp_path`, plus pinning `api_tokens_json=""` in open-mode fixtures. Tests only. |

**V3 · Medium · Verified (implementation review): `run.sh` overrides a token map configured in `.env` with its built-in dev tokens.**

| | |
|---|---|
| **Where** | `run.sh:6-8`, `config.py:8` |
| **Repro** | Put a token map in `.env`, unset the shell variables, apply `run.sh`'s exports → Settings now resolves the built-in `admin-token` map instead. |
| **Expected** | An explicit `.env` configuration wins over the dev fallback. |
| **Actual** | The process environment (set by `run.sh`) outranks `.env` in pydantic-settings, so the predictable dev admin token is used. Loopback-only, hence Medium. |
| **Why it's new** | The baseline exported an ignored variable name. |
| **Correction** | Only export the dev default when neither environment variable is set **and** `.env` defines neither key; or move the dev defaults behind an explicit `--dev` flag. |

**V4 · Medium · Verified (independent review): agent tags can no longer be changed through any API.**

| | |
|---|---|
| **Where** | `store.py:100-107` (reclaim preserves tags; `upsert_agent` removed) |
| **Repro** | Enroll `a1` with `linux`, then re-enroll with a new token (unbound or bound) and `windows` → 409, tags stay `linux`. |
| **Expected** | Operators can re-target an agent through an authorized path. |
| **Actual** | Only direct SQLite edits can change tags. On the baseline, re-enroll overwrote them, which was the S6 flaw. |
| **Correction** | Owner decision: an admin-only, audited tag update (fits with T24), **or** record tag immutability as intended in §7 and `docs/architecture.md`. |

**Low (non-blocking):**

| ID | Finding |
|---|---|
| V5 | Enrollment during SQLite writer contention raises an unclassified `OperationalError` (500 after 5 s). The token stays usable, and a retry succeeds (implementation review, Verified). Correction: map busy/locked to 503 with `Retry-After`. |
| V6 | Concurrent first start of a multi-worker deployment against a pre-M7 DB fails with `duplicate column name: secret_hash` in some workers (independent review, Verified). Correction: catch it and re-check `PRAGMA table_info`. |
| V7 | `test_t3a_route_inventory_requires_auth` walks FastAPI's internal `_IncludedRouter.original_router` (documentation research). The expected-subset assertion makes it fail loudly rather than silently, but it's coupled to framework internals. Correction: isolate it in a version-adapter helper. |
| V8 | In `tests/test_queue.py`, an assertion inside a worker thread can't fail the suite (independent review, Verified: a thread `assert False` still → passed). Correction: collect outcomes and assert after `join()`. |
| V9 | Surviving mutant M9: no test asserts `WWW-Authenticate` is absent on non-`/ui` 401s. Basic auth is not tested on non-`/ui` routes (test review). |
| V10 | Tests import helpers `from conftest` (fragile under `--import-mode=importlib`). |
| V11 | `/ui*` handlers close over `store` instead of using `Depends(get_store)` (architecture review). |
| V12 | Docs and metadata drift: the stale `store.py` docstring; this tracker's §2 text still says "tags unchanged unless supplied" and the audit detail as `{tags, bound}`; `pyproject.toml` description still claims mTLS and signed plugins; the `AND ?` boolean in the reclaim SQL is unclear. |

### Pre-existing defects confirmed (not M7 regressions; identical on `b9f2183`)

| ID | Sev | Finding | Evidence | Track |
|---|---|---|---|---|
| E1 | **High** | One shared sqlite3 connection is used from FastAPI's threadpool (C8): HTTP 500s, sqlite3 misuse errors (`SQL statements in progress`, `bad parameter or other API misuse`, `SystemError`), and jobs left `running` without ever being delivered. | Store-level: 20×40 jobs → **515 stranded (M7) vs 551 (baseline)**. HTTP-level: 7–12 HTTP 500s and stranded jobs per run (three independent reproductions). | **T11. Recommend promoting P2 → P0 next.** |
| E2 | **High** | The audit chain forks under concurrent appends; `verify_chain()` then reports tampering. | 4 threads × 10 appends → **20/20 chains fail verification on both trees**. Through the app: `verified:false` in 2 of 3 concurrent-poll runs (independent review). | **T12. Recommend P2 → P1, at least the append lock.** |

### Independent reviews (summaries)

- **Implementation review (correctness):**
  - Found E1 (reported as High; reproduced on both trees, so pre-existing), V3 and V5.
  - Confirmed enrollment, result outcomes and Poller retry behavior with direct scripts.
  - Its own full-suite run timed out in its environment; the 61 passes were confirmed by the other runs.
- **Architecture review:** implementation matches every §2 design decision; docs match the code; no scope creep; one Low (V11).
- **Test review:** 61 passed ×3; complete acceptance-to-test mapping; mutation 9/10; Low gaps V9 and `run.sh`.
- **Regression and quality review:**
  - No unintended regression against the baseline.
  - Found V4, E1, E2, V6, V8, V10 and V12.
  - Verdict: mergeable; fix E1 and E2 before relying on it for multi-agent fleets.
- **Reference research:**
  - Confirmed the sqlite3 legacy-transaction, `RETURNING`, pydantic-settings precedence, httpx predicate, Uvicorn `--factory` and `StrEnum` assumptions against official docs.
  - Found V7, plus untested settings precedence.
- **Coordinator:** clean-copy CI run, `run.sh --check` (V2), README and launcher flow, V1 discovery and reproduction, E1 and E2 reproduction on both trees, tree-integrity check.

### Readiness

- **Security scope of M7:** achieved and verified (probes, tests, regression comparison).
- **Commit readiness:** acceptable after the owner decides on V2/V3 (small test/launcher fixes) and V4 (a policy decision).
- **Deployment readiness (multi-agent): not ready.** Blocked by E1 → V1 and by E2.
- **Recommended next task:** T11's connection serialization (fixes E1 and V1), together with the T12 append lock (E2). It is small, and everything else depends on it.

## 9. Release readiness: Phase 5 (2026-11-30)

**Status: NOT READY for release.** The M7 change set is a sound, verified development milestone, but the project cannot be published or tagged as a release yet. The evidence is below.

### Git state (Verified)

| Item | State |
|---|---|
| Branch | `main`, tracking `origin/main` at `b9f2183`; 0 ahead / 0 behind |
| Remote | `github.com/5aranx/ShadowGate` |
| Tracked changes | 13 modified: `README.md`, `docs/architecture.md`, `docs/threat-model.md`, `run.sh`, 5 source files, 4 test files |
| Untracked | `tests/conftest.py`, `tests/test_agent_auth.py`, `tests/test_config_auth.py` (part of M7); `docs/assessment-2026-11-30.md`, `docs/tracker.md` (process docs) |
| Ignored local artefacts present | `.venv/`, caches, `shadowgate.db`, `.shadowgate/audit.log` (from 2026-10-04; correctly gitignored) |
| Empty local-only dirs | `src/shadowgate/server/api/`, `src/shadowgate/web/static/` (from 2026-10-04; not tracked by git) |
| Secrets scan (tracked + untracked) | No real credentials. Only the documented public dev placeholders (`admin-token`, `op-token`, `view-token`) in `run.sh` and `README.md`. |
| Local or internal references | At the time, the process docs (`assessment`, `tracker`) referred to local scripts, temporary paths and tool-specific names that are not in the repo. Cleaned up in §10. |
| Nothing staged, committed, pushed or tagged | Confirmed |

### Build and test (Verified, executed this phase)

| Check | Result |
|---|---|
| Clean copy of the working tree, `uv sync --frozen --extra dev` (test review and coordinator) | ruff clean · mypy clean (30 files) · pytest **61 passed ×3** · `uv.lock` unchanged |
| Suite with the token env vars unset / set | 61 passed / **6 failed** (V2 reproduced) |
| Import side effects | none (`import shadowgate.server.app` in an empty dir creates no files) |
| README commands, executed verbatim against `./run.sh` in the clean copy | All pass: mint → enroll → job → poll → result → stats → `audit?verify=true` = true; Basic `/ui` 200; YAML runbook pipeline → run created; the Python `Poller` snippet processed the run to `done` |
| CLI | `shadowgate --version` → 0.1.0; `shadowgate server` prints a placeholder and **exits 0** |
| Dependencies (documentation research) | No public advisory found affecting the locked versions (not an exhaustive scan). 4 declared dependencies are unused: SQLAlchemy, aiosqlite, itsdangerous, python-multipart. The build backend `hatchling` is unpinned. CI pins uv 0.12.22 against a lockfile produced by 0.13.x (compatibility unverified). Starlette TestClient httpx deprecation warning. |
| Python 3.12 (the CI version) | **Not executed locally.** No 3.12 interpreter; compatibility checked against documentation only. |

### Documentation changes in this phase (docs only; no source, test or config change)

**`README.md`, rewritten.** It covers purpose, a status banner, what exists today, architecture, technologies, prerequisites, installation, a configuration table (all 11 settings, with the 5 unused ones marked), running (`run.sh`, direct, walkthrough, runbook, Python agent), an API/auth summary, testing (with the V2 caveat), and complete user-visible known limitations. Every command in it was executed.

**`docs/architecture.md`, corrected:**
- audit integrity: truncation isn't detected, and concurrent appends fork the chain;
- "exactly-once" changed to "per-row atomic claim";
- the shared-connection concurrency defect;
- the queue test runs on separate connections;
- "duplicate" results are not re-audited;
- mTLS and the plugin gate are marked as not used at runtime.

**`docs/threat-model.md`, corrected:**
- assets (only runtime credentials);
- fail-closed wording (a malformed map fails in every mode; only an empty map plus insecure dev mode opens routes);
- a transport section (no TLS);
- per-IP, per-endpoint rate limiting;
- audit and concurrency failure-mode rows;
- the availability caveat on the agent-isolation statement.

**Reviews:**
- Documentation review: D1–D6, D11–D14, D16 and D18 all fixed, with no new inaccuracy; its two remaining nits were also fixed.
- Architecture review covered the project structure.
- Integration review covered (config surface, CLI exit codes, `data_dir` semantics, negative rate limit). Its points are documented.

### Release blockers (each needs an owner decision or approved code work)

| # | Blocker | Evidence | Needed |
|---|---|---|---|
| B1 | `pyproject.toml` declares MIT, but there is **no `LICENSE` file** | Documentation review D7 | **Resolved (§10):** MIT `LICENSE` added, `Copyright (c) 2026 5aranx` |
| B2 | Concurrent use is unreliable: stranded jobs and 500s (E1); valid agents get spurious 401, and the `Poller` stops (V1); the audit chain forks (E2) | Phase 4 §8 | **Resolved (§11)** for a single server process |
| B3 | The documented check `./run.sh --check` fails 6 tests (V2); `run.sh` overrides `.env` tokens (V3) | Phase 4 §8; clean-copy test run | **Resolved (§10)** |
| B4 | There is no runnable agent: the CLI subcommands are placeholders that exit 0 | Integration and test review | **Resolved (§12)** |
| B5 | Package metadata is stale: `pyproject` description claims mTLS and signed plugins; no CHANGELOG; the version is defined twice; unused dependencies | Documentation review D8–D10/D17; dependency review | **Resolved (§13)** |
| B6 | The process docs are untracked and contain local or internal references | Architecture review; coordinator | **Resolved (§10):** sanitized, to be committed |

### Not blocking, documented

- **V4:** tags are immutable after enrollment.
- **V5:** enrollment returns 500 when SQLite is busy.
- **V6:** startup race with multiple workers against an old database.
- **F2:** the one-time secret is lost if the audit write fails after commit.
- **R-obs 4:** the Poller drops results on 408/429.
- **Engine gap:** a retried result doesn't re-trigger the run engine.
- **Unused settings:** `host`, `port`, `org_key_path`, `ca_*`.
- **`data_dir`:** doesn't relocate the database or audit log.
- **Logging:** none.
- **Dev-only items:** V7–V12, F3, F7, F8.

All user-visible items are listed in the README's Known limitations.

### Readiness by scope

| Scope | Assessment |
|---|---|
| Commit M7 to `main` as a reviewed milestone (not a release) | Reasonable once the owner decides B3 (or accepts it as documented) and B6. Security goals are verified, and CI-equivalent checks are green. |
| Tagged pre-release / public publication | **Released:** `v0.1.0` tagged 2026-11-30 (B1–B6 resolved, §10–§13) |
| Multi-agent or networked deployment | Loopback multi-agent use works (B2, B4 resolved, §11–§12). Networked: **not ready**, no TLS (T14). |

## 10. Blocker 3 fix, license and documentation cleanup (2026-11-30)

**Scope (owner-approved):** fix B3, sanitize the process docs (B6), add an MIT license (B1), verify, and prepare the commit. T11 was not started.

### B3: root causes and fixes

| Issue | Root cause | Fix |
|---|---|---|
| **V2:** 6 tests failed under `./run.sh --check` (`test_server.py` ×3, `test_runs.py` ×2, `test_agent_auth.py::test_t2f_legacy_db_migration_and_reclaim`) | Their open-mode fixtures set `insecure_dev=True` but never pinned `api_tokens_json`. `Settings` therefore inherited `SHADOWGATE_API_TOKENS(_JSON)` from the environment (exported by `run.sh`) or from a `.env` in the working directory, which switched RBAC on, so `POST /tokens` without a header → 401 → `KeyError: 'token'`. The source was correct: explicit `Settings(...)` arguments already beat the environment. | `tests/conftest.py`: an autouse fixture removes every `SHADOWGATE_*` variable (any case), changes into the test's temporary directory (so no outside `.env` is read), and clears the `get_settings()` cache. The open-mode fixtures also pin `api_tokens_json=""` explicitly. No test was skipped, removed or weakened. |
| **V3:** `run.sh` overrode tokens configured in `.env` | `run.sh` exported its dev map whenever the shell had no token variable. Process environment beats `.env` in pydantic-settings, so `.env` was ignored. | The dev map is now exported only if no token variable is set in the shell **and** `.env` defines neither name. Names are matched case-insensitively, like the server. Explicit empty values are still respected (the server then fails closed). |
| Related | `--check` exported the dev tokens into the test run, which is what triggered V2 in the first place | `--check` exports no tokens |
| Related | `run.sh` exported `SHADOWGATE_DATA_DIR=.shadowgate`, which equals the built-in default and also overrode `.env` | Export removed; no behavior change by default |

**Command-line interface:** `./run.sh` and `./run.sh --check` keep the same arguments and output, except that the token line now says which source is in use.

### New regression tests: `tests/test_env_precedence.py` (16 tests)

**Settings source precedence (5 tests):**
- the `_JSON` name beats the legacy name;
- `.env` is read (both names);
- the environment beats `.env`;
- an explicit argument beats both.

**The real `run.sh` with a stub `uv` (nothing installed or launched), 10 tests:**
- no configuration → dev map;
- `.env` (`_JSON`, legacy with `export`, lowercase with spaces and a trailing comment) is not overridden;
- a commented-out `.env` line still gets the dev map;
- shell `_JSON` beats `.env`;
- the shell legacy name and a lowercase name are respected;
- an explicit empty value is respected and the server fails closed;
- `--check` runs the four steps and exports no tokens.

**Suite isolation (1 test):** the six formerly failing tests are re-run in a subprocess with both token variables exported and a `.env` present.

**Test-first check:** run against the pre-fix tree, the V2/V3 cases fail (6: the two `.env` cases, lowercase shell name, lowercase `.env`, `--check`, suite isolation), while the guards pass on both trees.

### Verification (Verified; all executed)

| Check | Result |
|---|---|
| `./run.sh --check` in the repo, plain | ruff clean · mypy clean · **77 passed** · exit 0 |
| `./run.sh --check` with `SHADOWGATE_API_TOKENS_JSON` exported (the old failure scenario) | **77 passed** · exit 0 |
| Clean copy: `uv sync --frozen --extra dev`, `uv run --frozen pytest -q`, `ruff check src tests`, `mypy` and `mypy --strict` | 77 passed · clean · clean · clean |
| README commands verbatim against `./run.sh` in the clean copy | All pass (mint → enroll → job → poll → result → stats → `audit?verify=true` true; Basic `/ui` 200; YAML runbook; Python `Poller` snippet completed the run's jobs) |
| V3 end to end: `.env` with a custom admin token, `./run.sh` | prints "from the environment or .env"; dev `admin-token` → **401**; `.env` token → **200** |
| `uv build --offline` | wheel and sdist both contain `LICENSE`; metadata `License: MIT`, `License-File: LICENSE`, `Author: 5aranx`; templates included |
| `uv.lock` | unchanged |

### Documentation cleanup (B6)

`docs/assessment-2026-11-30.md` and this tracker no longer contain machine-specific paths, references to local scripts, or names of the tools and agents used during development:
- Review attributions are now neutral roles (implementation, test, architecture, documentation/reference, independent review, coordinator).
- The former "agent assignment matrix" is now §3 "Working practice".
- The assessment's probes are mapped to the repo tests that now cover them. Concurrency reproductions are described in prose.
- All finding IDs and the phase history are preserved.

### License (B1)

`LICENSE` is the standard MIT text, `Copyright (c) 2026 5aranx` (holder and year confirmed by the owner). It agrees with `pyproject.toml` (`license = { text = "MIT" }`, `authors = 5aranx`) and is included by the build (above). The README has a License section.

### Independent review of this change set

No Critical or High findings. Resolved:
- the stale tracker state;
- the dangling §10 reference;
- inexact test IDs;
- the case-sensitive shell check in `run.sh` (fixed and tested);
- the README `--frozen` wording;
- a brittle subprocess assertion;
- missing `.env` edge-case tests.

Not changed: adding PEP 639 `license-files` to `pyproject.toml`, since the build already includes `LICENSE`.

### New observation (pre-existing; not fixed)

**N1 · Low:** a `.env` file may contain only ShadowGate settings. Any other key, even without the `SHADOWGATE_` prefix (e.g. `UNRELATED_VAR=1`), makes `Settings` fail with `extra_forbidden`, so the server won't start. The baseline `b9f2183` behaves identically. It's documented in the README Configuration section. **Resolved (§14):** keys without the `SHADOWGATE_` prefix are now ignored; unknown `SHADOWGATE_*` keys are still rejected.

## 11. Concurrency fix: T11 serialization, T12 append lock, Poller 401 (2026-11-30)

**Scope (owner-approved):** the B2 remedy only: serialize the shared sqlite connection
(T11 core), serialize audit appends (T12 lock), and make the Poller tolerate a transient
401 (V1 defense in depth). Transaction boundaries, the audit head anchor and O(1)
appends were not started.

| Finding | Root cause | Fix |
|---|---|---|
| **E1** (500s, sqlite3 misuse errors, stranded jobs) | `Store`, `SqlQueue` and `RunEngine` used one `check_same_thread=False` connection from FastAPI's threadpool with no lock | `server/db.py`: a `@locked` decorator. The three classes share one `threading.RLock`, held by every method that touches the connection. It is re-entrant, so nested engine calls run as one unit. Enrollment keeps its own connection with `BEGIN IMMEDIATE`. |
| **V1** (valid agent gets 401) | The credential lookup raced with other statements on the shared connection (E1) | Fixed by E1. Defense in depth: `Poller` retries a 401 up to `auth_retries` (default 3) consecutive times with linear backoff; any non-401 answer resets the count; 403 stops at once. |
| **E2** (audit chain forks) | `append` read the head and wrote the entry without a lock | One lock per resolved file path (shared by every `AuditLog` on that file) around head-read + write; `entries()` reads under it too. |

**Tests:** `tests/test_concurrency.py` (4) and 4 Poller tests in `tests/test_agent_auth.py`
(`test_v1_*`). On the unfixed tree, all 4 concurrency tests failed: the HTTP test saw
401, 404, 409 and 500 responses; the store and audit tests raised `InterfaceError` or
forked the chain. After the fix: `./run.sh --check` gives 85 passed with ruff and strict
mypy clean, and the concurrency file passed 5 consecutive runs.

**Still open:**
- The locks are per process. Run one server process; `--workers N` would fork the audit chain.
- Database work is handled one request at a time (correct, not fast).
- Multi-step commits remain (T11 transaction boundaries): F2 and the engine gap are unchanged.
- T12: tail truncation is undetected and appends are still O(n).
- V5 (enrollment 500 when SQLite is busy) is unchanged.

## 12. T10: working command line (2026-11-30)

**Scope (owner-approved):** T10 as planned in §1. Third-party plugins stay unloaded
until T13.

| Command | Behavior |
|---|---|
| `shadowgate server [--host] [--port]` | Builds the app from validated settings and runs uvicorn. Invalid or missing operator tokens: message and exit 2. Non-loopback bind: warning (no TLS). `run.sh` now starts the server this way. |
| `shadowgate agent enroll --server --agent-id [--tags] [--config]` | Reads the one-time token from stdin (hidden prompt on a TTY), never argv. Refuses an existing config file before contacting the server. Writes `{server_url, agent_id, agent_token}` with `O_EXCL` and mode 0600 (directory 0700). 403/409 → exit 3. |
| `shadowgate agent run [--config] [--poll-interval]` | Refuses a missing, malformed or group/other-accessible config (exit 2). Builtin actions only. SIGTERM or Ctrl-C → exit 0; persistent credential rejection → exit 3. |
| `shadowgate plugin list` | Lists the builtin actions. |
| No or unknown subcommand | argparse usage error, exit 2 (was exit 0). |

**Tests:** `tests/test_cli.py` (25), including an end-to-end test that runs `shadowgate
server` and `shadowgate agent run` as real processes: enroll over stdin, queue a job, the
agent completes it, the audit chain verifies, both stop on SIGTERM. Total 110 passed; ruff
and strict mypy clean. The README commands were also run live.

**Still open:**
- The secret is lost if saving the config file fails after enrollment (same class as F2).
- With the server down, `agent run` retries silently every interval; there is no logging.
- No service unit, credential rotation or revocation (not yet planned as a task).

## 13. B5: release metadata and T18 (2026-11-30)

**Scope (owner-approved):** B5, which includes T18. N1 was not changed.

| Item | Change |
|---|---|
| Stale description | `pyproject.toml` no longer claims mTLS or signed plugins; it describes what exists. |
| Version defined twice | `pyproject.toml` reads it from `src/shadowgate/version.py` (`dynamic = ["version"]`, `[tool.hatch.version]`). |
| No CHANGELOG | `CHANGELOG.md` (Keep a Changelog) with 0.1.0 marked Unreleased until tagged. |
| Unused code and dependencies (T18) | Removed `server/models.py` (unused, conflicting schema) and `sqlalchemy`, `aiosqlite`, `itsdangerous`, `python-multipart`. `uv lock` only removed those packages and `greenlet`; no other version changed. |

**Verification:** `./run.sh --check` passes, a clean frozen copy passes, and the built
wheel and sdist carry version 0.1.0, the new description, and no removed dependencies
(see the change log row).

## 14. After 0.1.0: N1, T11, T12, T14, CI and demo (2026-11-30)

**Scope (owner-approved):** N1; the rest of T11 and T12; T14 with **built-in TLS** (owner
decision over mTLS and proxy-only); a CI badge and a demo script.

| Item | Change | Tests (fail on the previous code) |
|---|---|---|
| **N1** | The `.env` source drops keys without the `SHADOWGATE_` prefix; unknown `SHADOWGATE_*` keys are still rejected; `shadowgate server` reports invalid settings without a traceback (exit 2). | 6 in `test_env_precedence.py` (4 failed before) |
| **T11** | `Transaction` (`server/db.py`) is the shared lock and the unit of work: nested calls join, the outermost exit commits, any error (or a swallowed nested error) rolls back. No helper commits. `/jobs`, `/agent/poll`, `/agent/result` are one transaction each. Enrollment writes its audit entry before committing. Audit appends inside a transaction are written just before the commit and dropped on rollback. Fixes F2 and the engine gap. | 9 in `test_transactions.py` (all failed before) |
| **T12** | `<log>.head` anchors count and head after every write; `verify()` reports entries, verified prefix, anchored count and the error (removed, rewritten, corrupt, missing anchor). A log changed behind the server's back gets an `audit_anchor_mismatch` entry on the next write, and the old anchor is kept. Head cached per file: O(1) appends. `/audit?verify=true` adds `verification`. | 12 in `test_audit.py` (all failed before) |
| **T14** | `shadowgate tls init` (CA + server cert, EC P-256, keys 0600, no overwrite); `server --tls-cert/--tls-key` (or settings) with load and permission checks; non-loopback plaintext bind refused unless `--allow-plaintext`; `agent enroll --ca-file` pins the CA in the credential file; agents refuse plain HTTP to non-loopback hosts and stop (exit 2) on certificate failure. | 13 in `test_tls.py`, including an HTTPS end-to-end run with wrong-CA rejection |
| **CI / demo** | CI installs from the lock file (`--frozen`), runs on Python 3.12 and 3.13, and runs `examples/demo.sh`; README badges (CI, release, license, Python). | demo run locally; CI runs on push |

**Verification:** `./run.sh --check` gives 151 passed with ruff and strict mypy clean; the
README HTTPS commands and the demo were run live.

**Still open:**
- No mTLS, certificate rotation or revocation; the CA key stays next to the server unless moved.
- The audit anchor is local: rewriting both files, or deleting the anchor before a restart, is not detected.
- If the database commit itself fails after the audit entries were written, the log holds entries for a change that did not happen (rare).
- Locks are per process: run one server process.

## 6. Change log

| Date | Change |
|---|---|
| 2026-11-30 | Tracker created from the Phase 1 assessment and Phase 2 planning. Inputs: implementation requirements, architecture review, test plan and definition of done, reference verification, and an independent T2 plan review (go-with-changes, R1–R9 incorporated). M7 marked Ready pending owner approval of OD1–OD3. |
| 2026-11-30 | Phase 3 started: owner approved the plan; M7 in progress. Decisions taken as the plan's recommendations: OD1 = bound enrollment tokens; OD2 = HTTP Basic (token as password) on `/ui*`; OD3 = keep loopback dev tokens in `run.sh`; OD4 deferred. Intended changes = §2 file table. Order: tests written first (must fail on baseline) → implementation T1 → T2 → T3 → contract docs and consistency check → independent review. |
| 2026-11-30 | M7 implemented and verified (61 tests, ruff and mypy clean, 18/18 probes fixed, smoke test passed). Independent review: F1 blocking, fixed; second pass clean. Status → In review, awaiting owner acceptance. Nothing committed. Follow-ups recorded in §7. |
| 2026-11-30 | Phase 4 verification of M7: **PASS WITH ISSUES** (§8). All §4 acceptance items pass; CI-equivalent clean-copy run passed; `run.sh --check` fails (V2). New: V1 (High: spurious 401 → agent stops), V2–V4 (Medium), V5–V12 (Low). Pre-existing E1 (shared connection: stranded jobs) and E2 (audit chain fork) reproduced on the baseline too; recommend promoting T11/T12. No source changed during verification; fixes await owner approval. |
| 2026-11-30 | Phase 5 release readiness: **NOT READY** (§9). Docs only: README rewritten (all commands executed verbatim); architecture and threat-model corrected for the audit, concurrency and transport findings (documentation review recheck: all fixed). Clean frozen build green (61 ×3); V2 reproduced. Blockers B1–B6 await owner decisions. Nothing staged, committed, pushed or tagged. |
| 2026-11-30 | B3 fixed (test isolation, `run.sh` token precedence), 16 regression tests added (77 total), MIT LICENSE added, process docs sanitized; independent review clean (no Critical/High). N1 recorded (pre-existing `.env` strictness). Prepared for commit (§10). |
| 2026-11-30 | B2 fixed for one server process (§11): shared-connection lock (E1, V1), per-file audit append lock (E2), Poller retries transient 401. 8 tests added (85 total); the 4 concurrency tests fail on the unfixed tree. T11 transaction boundaries and T12 anchoring/O(1) remain open. |
| 2026-11-30 | T10 done (§12): `shadowgate server`, `agent enroll` (token via stdin, 0600 credential file), `agent run`, `plugin list`; `run.sh` uses the CLI. 25 tests incl. a real-process end-to-end test (110 total). B4 resolved. |
| 2026-11-30 | B5 resolved with T18 (§13): accurate `pyproject` description, single-source version, CHANGELOG, removed `models.py` and 4 unused dependencies. 110 passed (repo and clean frozen copy); wheel metadata checked. All release blockers B1–B6 resolved; tagging awaits the owner. |
| 2026-11-30 | `v0.1.0` tagged on `main` (owner-approved); CHANGELOG dated. |
| 2026-11-30 | After 0.1.0 (§14): N1 fixed; T11 done (one transaction per request, audit at commit; F2 and engine gap fixed); T12 done (anchored head, verification detail, O(1) appends); T14 done (built-in TLS, CA pinning, plaintext refused off loopback); CI on 3.12/3.13 runs a new demo; README badges. 151 tests. |
