# Implementation Order and Stage Gates

This is the agreed sequence. Codex must not skip a stage or silently implement all stages in one large change.

## Stage 0 — Read-only inventory and plan

- Re-read current source, tests, project configuration, CI, and current Git status.
- Map current API and every known caller/consumer in this repository.
- Search the repository for all consequential action calls, direct calls, workers, retries, admin paths, and scheduled jobs.
- Identify existing outcome/audit/replay primitives before adding new storage or abstractions.
- Produce a file-by-file change plan and list unresolved decisions. **Stop and ask for approval before editing.**

## Stage 1 — Canonical action envelope (P0)

Goal: one immutable, versioned, unambiguous envelope binds authorization to the exact intended action.

Candidate fields to evaluate, not blindly copy: schema version; authenticated subject; canonical action identifier; target type and stable target ID; evidence digest where relevant; unique request/operation ID; canonical action-parameter digest; policy version; issue/expiry or freshness metadata. Keep sensitive raw parameters out of logs and proofs unless there is a reviewed reason.

Requirements:
- Define canonical serialization and digest rules, including encoding, field ordering, missing/null distinctions, duplicate/unknown fields, and version migration.
- Make request and verified claims match exactly on every security-relevant field.
- Never trust subject/target/parameters supplied by an LLM or untrusted caller without resolution by the action-path adapter.
- Preserve backwards compatibility only if it does not create a legacy bypass. If safe compatibility is unclear, use an explicit versioned API and document the breaking change.
- Do not build a Sentinel OS adapter until `target_type`, `stable_id`, `evidence_hash`, action, parameters, policy version, and identity mappings are explicitly agreed.

Gate: focused unit tests demonstrate any mismatch denies and the callback is not invoked.

## Stage 2 — Grant freshness and revalidation (P1)

Goal: prevent a once-valid decision/grant from being used after relevant authority or context has changed.

- Review existing expiry/clock-skew checks before extending them.
- Specify policy-version binding and the exact behavior when policy version is unknown or changed.
- Define whether target/evidence changes require reauthorization.
- Add a revocation/status seam only if its trust source, outage semantics, caching, and freshness limits can be stated. Fail closed when a required check is unavailable.
- Treat the time between authorization and external effect as a TOCTOU risk. Revalidate immediately before effect where necessary; document the remaining race.
- Do not invent a revocation protocol, identity provider, cryptography, or trust root.

Gate: tests cover stale policy, revoked/unknown status where supported, expired grant, and revalidation-service failure. If no production authority exists, deliver a typed interface and explicit NOT IMPLEMENTED status rather than a fake production implementation.

## Stage 3 — Complete action-path enforcement (P2)

Goal: establish whether every real path to the selected consequential effect passes through the gate.

- Select one actual action consumer only after identifying it in source. If no consumer exists in this repository, do not invent one: document that integration is blocked and provide a small adapter contract/example clearly labelled non-production.
- Trace API entry, queue, worker, retries, scheduled/admin/direct calls, and any alternate execution path.
- Put enforcement at the narrowest shared effect boundary that is actually common to all routes, or document why process/deployment-level controls are needed.
- Add negative tests for every discovered bypass route and a positive test for the authorized route.
- Do not claim “all paths gated” based only on unit tests of `Enforcer.execute()`.

Gate: a source map and tests prove coverage for the selected consumer. Unknown routes remain UNKNOWN, not passed.

## Stage 4 — Effect ledger, idempotency, and reconciliation (P3, only for a real consumer)

Goal: distinguish authorization from attempt, effect, and outcome.

- First inspect CNS, TIE, or other existing ≡TACK evidence/ledger facilities and the selected consumer's idempotency support. Reuse/adapt existing facilities where justified; do not create a competing universal audit database by default.
- Keep distinct states for `AUTHORIZED`, `ATTEMPTED`, `COMPLETED`, `FAILED`, and `OUTCOME_UNKNOWN` (names may be adapted to repo conventions).
- Correlate request/envelope digest, grant/proof digest, policy version, gate decision, attempt, downstream operation ID, and independently observed result without logging secrets.
- A timeout after an external call must not be reported as failure if the effect may have happened; represent outcome unknown and reconcile.
- Define retry/idempotency keys and behavior for repeated requests. Single-use grants do not provide exactly-once external effects.
- Handle partial effects and compensation explicitly; do not claim atomic rollback across systems without evidence.

Gate: tests cover success, pre-effect failure, downstream failure, timeout/unknown result, duplicate retry, and reconciliation. If no real consumer is available, specify the interface and defer implementation.

## Stage 5 — Delegation and agent identity chain (P4, conditional)

Only implement if source inspection confirms ≡TACK needs to authorize agent/tool/service delegation now.

- Bind initiating human/principal, acting agent/service, delegated authority, parent request/trace ID, action/target scope, expiry, and delegation depth/limits.
- Each delegation must be no broader than the authority delegated to it; no implicit privilege escalation.
- Define revocation and audit linkage across the chain.
- If the current use case has no delegated action path, record this as DEFER, not a speculative feature.

## Stage 6 — Other controls, only where evidence justifies them

Consider in this order, without creating redundant systems:
1. Risk-tiered action controls and independent approval for high-impact actions.
2. Bounded authority (quotas/budgets/maximum action counts).
3. Emergency stop / scoped deny with protected configuration and auditable changes.
4. Policy/verifier/trust-root supply-chain controls.
5. Cross-system identity/provenance integration.
6. Recovery/compensation semantics for partial external effects.
7. Conformance and bypass testing in CI/deployment.

For each, inspect existing ≡TACK components first and assign one disposition: INTEGRATE, PARTIAL, ADAPT, CONCEPT ONLY, SEPARATE, DEFER, REJECT, or NO ACTION. Do not build a second policy engine, custom cryptography, universal transaction framework, or duplicate CNS/TIE ledger without a specific source-grounded gap.

## Final stage gate

Return a summary separating INSPECTED / EXECUTED / INFERRED / UNKNOWN. Report exact tests run and results, changed files, unresolved risks, and whether any production integration was actually exercised. Never claim production readiness, complete path coverage, or exactly-once behavior without corresponding evidence.
