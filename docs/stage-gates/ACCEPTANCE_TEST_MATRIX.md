# Acceptance and Adversarial Test Matrix

Codex must map each test to a concrete test name/file and mark it implemented, existing, blocked, or not applicable with a reason. Do not report tests as passed unless executed.

## Stage 1 — Envelope binding

- Same envelope + valid test grant: guarded callback invoked exactly once.
- Subject substitution: deny, callback not invoked.
- Action substitution: deny, callback not invoked.
- Target type or target ID substitution: deny, callback not invoked.
- Evidence digest substitution or removal where required: deny.
- Action-parameter digest substitution: deny.
- Request/operation ID substitution: deny.
- Policy version substitution or unknown required version: deny.
- Unsupported schema version, duplicate fields, ambiguous serialization, malformed digest: deny.
- Canonicalization is deterministic for equivalent valid input and does not collapse security-distinct input.
- Raw secrets/parameters do not leak into decision/audit records.

## Stage 2 — Freshness and revocation

- Expired and future-issued grants remain denied.
- Grant lifetime above policy remains denied.
- Changed policy version: reauthorize or deny according to explicit policy.
- Revoked grant/issuer where revocation is supported: deny.
- Revocation/status source unavailable or stale beyond the declared bound: fail closed where check is mandatory.
- Target/evidence changed after initial decision: no stale permit is reused.
- Revalidation error/exception: no action callback.
- Clock skew and time source assumptions are tested and documented.

## Stage 3 — Path coverage

For every discovered path (API, queue worker, retry, schedule, admin, direct/internal call as applicable):
- Denied/indeterminate/malformed decision does not invoke the consequential effect.
- A route cannot bypass the shared enforcement boundary.
- Authorized path invokes the effect only after all required checks.
- Exceptions in decision, verifier, replay store, or adapter fail closed.
- Tests identify the real consumer and do not rely solely on a fake callback.

## Stage 4 — Effect/outcome integrity

- Authorized request records an attempt before/at the documented boundary.
- Confirmed success records completed with downstream evidence.
- Pre-effect exception records failed without falsely claiming effect.
- Timeout after dispatch records outcome unknown until reconciled.
- Duplicate/retry uses the documented idempotency strategy.
- Partial downstream effect is not reported as atomic rollback.
- Ledger/audit outage behavior is explicit and tested for the chosen risk tier.
- Correlation fields are stable and secrets are redacted.

## Stage 5 — Delegation, if applicable

- Delegated scope cannot exceed parent scope.
- Wrong initiator, agent, target, action, parent ID, depth, or expiry denies.
- Revoked parent delegation blocks descendant use.
- Audit links initiator, delegate, and action without trusting model-supplied identity claims.

## Cross-cutting red-team checks

- Caller cannot set a boolean such as `approved=True` to bypass trusted proof verification.
- A compromised/permissive verifier is explicitly documented as a trust-boundary failure; tests do not pretend to prove issuer integrity.
- Cross-process/cross-host replay tests match the chosen store's actual coordination scope.
- Configuration or trust-root change cannot silently broaden permissions.
- Audit differentiates permitted, attempted, completed, failed, and outcome-unknown.
- No test fixture, mock, or example is accidentally selectable as a production verifier.
- Existing tests continue to pass unless a deliberate breaking API change is documented and migrated.
