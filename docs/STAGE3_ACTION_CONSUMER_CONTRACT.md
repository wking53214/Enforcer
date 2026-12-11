# Stage 3: Action consumer map and adapter contract

## Status: BLOCKED / UNKNOWN

No real consequential action consumer is present in this Enforcer checkout.
The repository has no application API, queue worker, scheduled task, admin
handler, deployment client, payment client, or other downstream action
implementation. Consequently, no source-grounded effect path can be selected,
and complete path enforcement or bypass coverage cannot be demonstrated here.
Outside this repository, ZTS `src/zts/release.py` calls `Enforcer.execute` at
its release boundary (pinned at commit `e4d5688`); that path is not mapped or
tested here, so the status above is unchanged.

## Inspected path map

| Path | Source evidence | Classification |
|---|---|---|
| `Enforcer.execute()` | `src/enforcer/gate.py`; calls `authorize()` and invokes only its caller-supplied callback after allow | Real library enforcement method; no real consumer in this repository |
| CNS wrapper | `src/enforcer/cns_integration.py`; calls `Enforcer.execute()` with a caller-supplied callback and optional outcome observer/gate | Generic optional composition seam; not an action consumer |
| Deployment example | `README.md`; names `perform_deployment` and placeholder trusted adapters | Illustrative only; implementations and route map are absent |
| Unit tests | `tests/test_gate.py`, `tests/test_cns_integration.py`; actions and authority adapters are local fakes | Test coverage only; not production adapters |
| Replay store | `src/enforcer/replay.py`; SQLite persistence for nonce/request replay state | Internal Enforcer persistence, not a consequential consumer |
| API, queue, worker, retry, schedule, admin, direct-effect paths | No such code found under `src/` | UNKNOWN outside this repository; not applicable to present source |

The local path beginning at `Enforcer.execute()` is covered by gate unit tests,
but it starts after the absent caller has resolved identity, target, policy,
proof, and callback. It does not establish that any real action route enters
that method. The CNS result adapter does not change that fact.

## Contract required from a real consumer

Before selecting an effect for Stage 3, its owner must identify the concrete
effect and all entry paths that can reach it. The adapter must then:

1. Resolve `subject_id` from the consumer's authenticated principal and resolve
   `target_type` plus stable `target_id` from the consumer's trusted target
   resolver. Do not accept model-supplied identity or target claims.
2. Supply the canonical action ID, unique request/operation ID, action-specific
   canonical parameter digest, current policy version, and evidence digest
   where the action contract requires evidence. No mapping to another
   repository's target or evidence vocabulary is assumed by Enforcer.
3. Obtain the proof from an independently controlled issuer and configure the
   reviewed verifier and current-status revalidator. Neither production
   adapter exists in this repository today; test fakes cannot fill this role.
4. Route the actual effect callback through `Enforcer.execute()` or
   `execute_with_cns()`. Do not call `authorize()` as a preflight and then
   reuse the consumed single-use proof. Do not expose another direct path to
   the effect.
5. Trace HTTP/API, queue, worker, retry, scheduled, administrator, and internal
   calls as applicable. Add a positive test and a denial/bypass test for every
   discovered path, including verifier, revalidator, replay-store, and adapter
   failures.
6. If using CNS OMEGA, provide an observer tied to the actual downstream
   outcome and an OMEGA gate that binds that observation. A callback return or
   CNS digest alone is not independent evidence that an external effect
   completed. A timeout after dispatch remains outcome unknown until reconciled.

## Gate decision

Stage 3 production integration is **BLOCKED / UNKNOWN** pending a real
consumer, its owner-approved identity/target/policy mappings, and a source map
of every path to the effect. No fake consumer or effect adapter was added.
Resume Stage 3 when those source files and adapter contracts are available;
Stage 4 remains conditional on selecting that real consumer.
