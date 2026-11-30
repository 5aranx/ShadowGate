# Threat model

ShadowGate is meant to be run **only** on infrastructure you own and have been
authorized to administer. It is designed to make unauthorized use hard.

## Assets

- Credentials: one-time enrollment tokens, per-agent tokens (the only agent credential used at runtime), and the operator token map. Signing keys and certificates (`crypto/`) are not generated or used yet.
- The job queue and task results (may contain host metadata)
- The audit log's integrity

## Trust boundaries

- **Agent identity:** `/enroll` is authorized by a single-use, expiring enrollment
  token (optionally bound to a specific `agent_id`). On success, the server
  issues a random per-agent token (`agent_token`) once and stores only its
  SHA-256 hash (`secret_hash`). `/agent/poll` and `/agent/result` require
  `X-ShadowGate-Agent-Token` and derive `agent_id` from that credential.
  *Note: mTLS (`crypto/mtls.py`) is not yet implemented/wired (deferred to T14).*
- **Re-enrollment:** Re-enrolling an existing `agent_id` is rejected with `409`
  (unless reclaiming a legacy row with no `secret_hash` using an
  `agent_id`-bound token, which preserves its existing tags).
- **Enrollment tokens:** Single-use and expire; a second use of a burned token,
  expired token, or token bound to a different `agent_id` is rejected with `403`.
- **Operator RBAC & fail-closed config:** Non-public operator and UI routes
  (`viewer`/`operator`/`admin`) are gated via `SHADOWGATE_API_TOKENS_JSON`
  (with `SHADOWGATE_API_TOKENS` fallback), accepting `Bearer` tokens or HTTP
  Basic auth (token as password) on every role-protected route (viewer, operator and admin), with a
  `WWW-Authenticate: Basic` challenge header sent on `/ui*`. A malformed token
  map (invalid JSON, unknown role, empty/whitespace/`:` token) aborts startup in
  every mode; an *empty* map is accepted only when `SHADOWGATE_INSECURE_DEV=true`,
  which leaves operator routes unauthenticated. `/tokens` and `/enroll` are
  rate-limited per source IP and per endpoint (behind a reverse proxy, all
  clients share the proxy's IP).
- **Transport:** there is no TLS. Bearer, Basic and agent credentials travel in
  clear text on every request. Bind to loopback, or terminate TLS in a proxy you
  control; do not expose `/ui` or the API beyond a trusted network.
- **Plugin gate:** `plugins/gate.py` and `crypto/signing.py` exist, but
  third-party plugin verification is not yet wired into an agent CLI.

## Explicit non-goals / guardrails

- **No remote shell execution plugin.** Actions are narrow, declared
  data-fetchers (`system_info`, `disk_health`, `file_fetch`, `service_status`).
- **No obfuscation, no traffic hiding, no persistence mechanisms, no
  exfiltration channel.** Any PR introducing these is rejected.
- Agents only ever pull work that names their own agent id (`claim_next(agent_id=…)`);
  no cross-agent claim has been observed, including under concurrency. Under
  concurrent requests a *valid* agent token can transiently be rejected with 401
  (an availability issue, not an isolation one).

## Failure modes

| Failure | Handling |
|---|---|
| Duplicate HTTP delivery of a result | Same owner + terminal with same `ok` → `200 {"status": "duplicate"}` (no audit/engine side effects); different `ok` or non-`running` → `409`; unknown/other-agent job → `404` |
| Worker crash mid-job | Row stays `running`; operator surface for re-queue (future) |
| Audit log edited or reordered | `verify_chain()` returns false |
| Audit log truncated or emptied | **Not detected**: still returns true (nothing anchors the head) |
| Concurrent audit writes (no tampering) | `verify_chain()` can return false; `append` is not serialized |
| Concurrent HTTP requests | Shared sqlite connection is not thread-safe: HTTP 500s, jobs left `running` undelivered, occasional spurious 401 for a valid agent token |
| Compromised plugin package | Gate exists in `plugins/gate.py` but is not yet wired into an agent CLI |
| Enrollment token reuse / re-enroll | Burned/expired/wrong-agent token → `403`; existing `agent_id` → `409` (token not burned) |

## Reporting

If you find a way this gives an unauthorized party control of an agent, open an
issue — that's a high-severity bug.
