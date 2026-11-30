# Changelog

All notable changes to ShadowGate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). The version is defined once, in
`src/shadowgate/version.py`.

## [Unreleased]

### Added
- Audit head anchor (`<log>.head`): `GET /audit?verify=true` now detects removed or rewritten
  newest entries and returns a `verification` object (entries, how many verified, anchored
  count, error). Tampering found while writing is recorded as `audit_anchor_mismatch` and
  the old anchor is kept.

- Built-in HTTPS: `shadowgate tls init` (private CA + server certificate),
  `shadowgate server --tls-cert/--tls-key`, and `agent enroll --ca-file`, which pins the
  CA in the agent's credential file.

- `examples/demo.sh`: one-command end-to-end demo (HTTPS, three agents, a runbook run,
  audit verification and a tamper check). CI runs it, on Python 3.12 and 3.13.

### Changed
- The server refuses a non-loopback bind without TLS (`--allow-plaintext` overrides), and
  agents refuse plain HTTP to non-loopback hosts. An agent stops (exit 2) when the server
  certificate fails verification instead of retrying forever.
- Audit appends are O(1) instead of re-reading the whole log.

### Fixed
- Each request is now one database transaction. A failure part-way (audit write, run
  engine, enqueue) rolls everything back: no job stuck `running` after a failed claim, no
  enrollment whose credential nobody received, and a retried result after a server error
  is recorded and advances the run instead of returning `duplicate`.
- Audit entries are written just before the database commits and dropped on rollback.
- A `.env` file may hold other programs' variables; only unknown `SHADOWGATE_*` keys are
  rejected, and `shadowgate server` reports them without a traceback.

## [0.1.0] - 2026-11-30

First pre-release. Suitable for loopback evaluation with several agents on one host;
not for networked use (no TLS). See README, Known limitations.

### Added
- Control server (FastAPI): agent enrollment with one-time tokens, a per-agent job queue
  with exactly-once claim, job results, and a read-only dashboard at `/ui`.
- Runbooks: dependency graphs of actions, fan-out by agent tag, a per-run concurrency cap,
  and compensating steps on failure.
- Hash-chained, append-only audit log with `GET /audit?verify=true`.
- Operator access control: viewer, operator and admin tokens (Bearer, or HTTP Basic on
  `/ui`). The server refuses to start without tokens unless insecure development mode is
  set explicitly.
- Agent identity: each enrolled agent receives its own secret (stored hashed) and can only
  claim and complete its own jobs. Enrollment tokens can be bound to one agent id.
- Command line: `shadowgate server`, `shadowgate agent enroll` (token read from stdin,
  credential saved with mode 600), `shadowgate agent run`, `shadowgate plugin list`.
- Builtin actions: `system_info`, `disk_health`, `file_fetch` (size only, never contents),
  `service_status`.
- `run.sh` launcher and `run.sh --check` (ruff, strict mypy, pytest).
- MIT license.

### Fixed
- Concurrent requests no longer produce HTTP 500s, stranded jobs or spurious agent 401s,
  and concurrent audit writes no longer fork the hash chain (single server process).
- The agent retries a transient 401 before stopping.
- The test suite no longer depends on the caller's environment or `.env`; `run.sh` no
  longer overrides tokens configured in `.env`.

### Removed
- Unused SQLAlchemy models (`server/models.py`) and the unused `sqlalchemy`, `aiosqlite`,
  `itsdangerous` and `python-multipart` dependencies.

[0.1.0]: https://github.com/5aranx/ShadowGate/releases/tag/v0.1.0
