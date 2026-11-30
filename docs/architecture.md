# Architecture

```
            +-------------------+        HTTP + Agent Token   +-------------------+
 operator   |  shadowgate       |  <---------------------->   |  shadowgate agent |
 dashboard  |  server (FastAPI) |  HTTPS, server CA pinned    |  (CLI: enroll,    |
            |                   |                             |   run; Poller)    |
            |  Store (sqlite)   |                             |   executor        |
            |   qjobs (WAL)     |                             |   builtins        |
            |  RunEngine        |                             +-------------------+
            |  AuditLog (chain) |
            +-------------------+
```

## Control-plane components

| Module | Responsibility |
|---|---|
| `server/app.py` | FastAPI surface: tokens, enroll, jobs, poll, result, runs, ui |
| `server/store.py` | One WAL sqlite connection shared by agents, tokens, queue and runs (enrollment uses a short-lived dedicated connection). Access to it is serialized; see Queue concurrency. |
| `server/queue.py` | Atomic per-row claim via `UPDATE … RETURNING`; completion is owner- and status-checked |
| `server/runs.py` | DAG materialization, concurrency cap, compensation |
| `server/audit.py` | Append-only SHA-256 hash chain; detects edited or reordered entries (limits below) |
| `server/orchestrator.py` | Runbook YAML, validation, cycle rejection, targeting |
| `plugins/loader.py` | Builtin + `entry_points` discovery |
| `plugins/gate.py` | ed25519 signature gate for external plugins (not used at runtime yet) |
| `crypto/mtls.py` | Local CA, per-agent cert issuance (not used at runtime yet) |
| `crypto/signing.py` | Org key generation, manifest sign/verify |

## Data flow

1. Operator mints a one-time enrollment token (`POST /tokens`, optionally bound to an `agent_id`) → agent burns it once (`POST /enroll`) → `agents` stores `secret_hash` (SHA-256) and returns a one-time `agent_token`. (Transport: server-side TLS, with the server CA pinned in the agent's credential file; agents do not use client certificates.)
2. Operator enqueues a job (`POST /jobs`) or starts a runbook (`POST /runs`).
3. Agent short-polls `POST /agent/poll` with `X-ShadowGate-Agent-Token` (long-poll is not yet implemented); server authenticates the agent and claims that agent's next queued job atomically (`claim_next(agent_id=...)`).
4. Agent executes the action (builtins; signed third-party plugin registry is not yet wired into an agent CLI) and posts `POST /agent/result` with `X-ShadowGate-Agent-Token`; server enforces job ownership (`id`, `agent_id`, `status='running'`).
5. Server completes the job and updates the run state machine; each accepted transition is appended to the audit chain. A retried identical result is acknowledged as `duplicate` without a new audit entry or engine call.

## Queue concurrency

`SqlQueue` claims with a single `UPDATE` constrained to `status='queued'` and
`RETURNING`, so two workers cannot claim the same row. WAL + `busy_timeout`
make multi-connection reads live. `tests/test_queue.py` runs 8 threads over 40
jobs, each on its **own** connection, and asserts zero duplicate claims.

The running server shares **one** connection across FastAPI's request threads.
`Store`, `SqlQueue` and `RunEngine` share one `Transaction` (`server/db.py`): a
re-entrant lock that is also the unit of work. Every method that touches the
connection runs inside it; nested calls join the outer unit, the outermost exit
commits, and any exception rolls everything back. Endpoints that do several things
(claim + audit, complete + audit + run engine, enqueue + audit) wrap them in
`with store.transaction():`. Audit entries appended inside a transaction are held
back and written just before the commit, and dropped on rollback, so the log and
the database agree. `tests/test_transactions.py` injects a failure between each
former commit point. `tests/test_concurrency.py` drives 5 agents polling in
parallel over HTTP and 20 threads on one store, and asserts no errors, no
spurious 401s and no stranded jobs.

Remaining limits: the lock is per process (run one server process), and requests
that touch the database are handled one at a time.

## Plugin trust

Builtin actions ship with the package and are implicitly trusted. Third-party
discovery (`plugins/loader.load_entry_points`) and ed25519 manifest
verification (`plugins/gate.make_verifier` for `shadowgate_plugin.json`) exist
in the codebase, but are not yet wired into an agent CLI.

## Audit integrity

`AuditLog.append` writes `prev = sha256(canonical(last_entry))` into each JSONL
line, and `verify()` recomputes the chain. After every write, the sidecar
`<log>.head` records `{count, head}`. Verification reports `ok`, the number of
entries, how many leading entries check out, the anchored count, and an error:

- an edited, reordered or corrupt entry: where the chain breaks;
- a log shorter than its anchor: the newest entries were removed;
- a log whose entry at the anchored position has a different hash: rewritten;
- a missing or unreadable anchor.

If the server finds the log changed behind its back when it next writes, it
keeps the old anchor as `<log>.head.<timestamp>` and appends an
`audit_anchor_mismatch` entry before continuing, so the evidence survives and
`verify()` keeps failing.

Appends are O(1): the head hash, entry count and file size are cached per file,
and the file is re-read only when its size shows another writer.

Known limits:
- **The anchor is local.** Rewriting the log and its anchor consistently, or
  deleting the anchor and restarting (an existing log without an anchor is
  adopted as-is), is not detected. Signed or off-host checkpoints are future work.
- **Appends are serialized per process.** Two processes writing the same file
  can still fork the chain.
