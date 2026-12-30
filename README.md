# ≡TACK Enforcer

**Status: prototype, version 0.1.2 in `pyproject.toml`: not production-ready and not the final One Ring architecture.**

Enforcer is a small, fail-closed authorization-gate prototype. It tests one narrow property needed by Project One Ring: a consequential action callback should not be invoked unless an external verifier authenticates a grant bound to the exact versioned action envelope, a trusted revalidator confirms current status, and the grant is current and unused.

This repository does **not** decide the final One Ring architecture. The constitutional and repository investigation must establish whether this capability belongs here, in an existing repository, or behind an adapter. Treat this code as an inspectable prototype whose value must be proven against real action paths.

## Role Within ≡TACK

- **What it is.** A small authorization gate: it runs a caller's action only if an external verifier authenticates a grant bound to the exact action envelope, a revalidator confirms it is still current, and a replay store records it as used once.
- **Authority matrix.** Enforcement for the one callback routed through `execute`, plus replay prevention. Authentication and the authority to grant are supplied by adapters the deployer provides (the defaults reject everything). It does not define policy, mint grants, or generate durable evidence beyond the replay record.
- **Does not own.** Issuing grants, trust roots, identity, policy, or any action path that does not call `execute`.
- **Depends on.** The standard library for the gate. CNS is an optional, caller-supplied adapter (`docs/CNS_INTEGRATION.md`). CI's `cns` job installs CNS `v5.0.0` (it installed `v4.5.1` until 2026-12-30, `v4.4.0` until 2026-12-23, `v4.3.0` until 2026-12-02, and `v4.0.0` until 2026-11-29). The suite passed against `v4.0.0` and `v4.1.0` (EXECUTED 2026-11-18); CI's `cns` job ran it against `v4.3.0` (run 46336206785 at `d41ad09`, 2026-11-30: 74 tests, none skipped, Python 3.11 to 3.13). It was run against `v4.4.0` on 2026-12-09 at `941b876`: 74 passed, 8 subtests passed.
- **Depended on by.** ZTS (checked 2026-11-18). Its optional `enforcer` extra pins this repository at commit `e4d5688` (version 0.1.2, 20 commits behind main `941b876` on 2026-12-09; no file under `src/` differs), and its G7 release boundary calls `execute`. ZTS also ships its own adapters for the seams this repository leaves open: an Ed25519 proof verifier, an HTTPS status revalidator and a PostgreSQL replay store. That code lives in ZTS, not here, and this README does not vouch for it. "No real consumer or production verifier was found in this repository" (below) is still true of this repository's own files. No other consumer was looked for.
- **Verified versus declared.** Verified by the unit tests, which use a test-only fake verifier. Declared only: any production use with a real verifier.
- **Fail behavior.** Closed by default: the default verifier and revalidator reject every request, and a denied gate does not call the callback. **Bypass:** anything that performs the action without calling `execute`, a permissive verifier, write access to the replay database, and the gap between the revalidation check and the effect (documented TOCTOU window).

EXECUTED 2026-11-18 at `e425c06`, Python 3.13, each run in an environment that held nothing else. The Quick start command below ran 74 tests: 69 passed and 5 were skipped, because those five need CNS. As CI's `cns` job runs it (CNS `v4.0.0` installed and `ENFORCER_REQUIRE_CNS=1`): 74 passed, none skipped, and the same with CNS `v4.1.0`. An earlier line here said "74 passed, 0 failed" (2026-11-15); that count is the with-CNS one. Not run on that date: CI itself, Python 3.11 and 3.12. CI ([`.github/workflows/tests.yml`](.github/workflows/tests.yml), [runs](https://github.com/wking53214/Enforcer/actions/workflows/tests.yml)) has two jobs on Python 3.11, 3.12 and 3.13: `unit-tests` (standard library only, the 5 CNS tests skip) and `cns` (CNS `v5.0.0` installed, `ENFORCER_REQUIRE_CNS=1`, no skips). With `v4.4.0`, run 48412072738 at `758bb9e` (2026-12-09) passed all six: 74 tests each, from the job logs.

## What is implemented

- Immutable, versioned action envelopes and grant-claim records.
- Fail-closed proof-verifier integration seam. The default verifier rejects every proof.
- Fail-closed authorization revalidation seam. The default revalidator rejects because no trusted current-policy/revocation source is selected.
- Exact binding checks for subject, action, target type and ID, optional evidence digest, request ID, parameter digest, policy version, and schema version.
- Current authorization status, policy-version context, and bounded freshness checks immediately before replay consumption and callback invocation.
- Expiry, future-issued, and maximum-lifetime checks.
- Atomic local replay prevention using SQLite uniqueness constraints.
- `execute(...)`, which does not invoke the supplied callback when the gate denies.
- Atomic replay behavior tested across multiple SQLite connections.
- Standard-library unit tests for positive and adversarial cases.

## What is deliberately not implemented

- A production cryptographic proof verifier or identity provider.
- A way to issue authorization grants. The issuer and trust roots must be selected and independently controlled; the gate must not mint its own authority.
- Policy discovery, constitutional interpretation, amendment approval, appeal adjudication, memory/continuity authority, or multi-repository governance.
- A repository-wide mechanism that makes every possible action path call this gate.
- Distributed replay protection across hosts.
- A claim that evidence is true merely because a digest matches.

Those gaps are not quietly filled by mocks. Tests use an explicitly test-only fake verifier; it is not safe for production.

## Quick start

Requires Python 3.11 or newer. No runtime third-party dependencies.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Example integration shape:

```python
from enforcer import ActionRequest, Enforcer

# Supply independently reviewed adapters for both trust boundaries. Both
# defaults reject all until configured against real authority sources.
with Enforcer(
    verifier=trusted_verifier,
    revalidator=trusted_revalidator,
    replay_store=shared_replay_store,
) as gate:
    request = ActionRequest(
        subject_id=authenticated_subject.id,
        action="deploy:release",
        target_type=resolved_deployment.target_type,
        target_id=resolved_deployment.target_id,
        request_id=operation.request_id,
        parameters_sha256=operation.canonical_parameters_sha256,
        policy_version=policy.version,
        evidence_sha256=operation.evidence_sha256,
        schema_version=1,
    )
    outcome = gate.execute(request, signed_grant_bytes, perform_deployment)
    if not outcome.action_invoked:
        raise PermissionError(outcome.decision.reason_code)
```

The example describes an integration shape; it is not a working deployment adapter. Both trusted adapters must be independently selected, implemented, configured, and reviewed. The identifiers must come from trusted action-path inputs, not from model-generated claims. The context manager closes the replay store; it does not roll back an already consumed grant.

## Install

To use the package from another project, install it from a checkout (Python 3.11 or newer, standard library only):

```bash
pip install .
python -c "import enforcer; print(enforcer.__version__)"
```

The distribution name is `tack-enforcer`; the import name is `enforcer`. The repository has no tags, so another project pins a commit, as ZTS does: `pip install "tack-enforcer @ git+https://github.com/wking53214/Enforcer.git@<commit>"`. Checked 2026-12-09: a fresh virtual environment, `pip install .`, then the example below and the unit tests (74 tests, 5 skipped because they need CNS) ran as described.

## Reason codes

Every `Decision` carries a `reason_code`. The checks run in this order and the first failing check decides (`src/enforcer/gate.py`).

| Code | Meaning |
|---|---|
| `PROOF_MISSING` | No proof, or an empty or non-bytes proof. |
| `PROOF_INVALID` | The verifier raised `ProofVerificationError`. |
| `VERIFIER_ERROR` | The verifier raised any other exception. |
| `CLAIMS_INVALID` | The verifier returned something that is not `GrantClaims`, or has no stable id. |
| `SCOPE_MISMATCH` | A grant field differs from the request (the message names the field). |
| `GRANT_NOT_YET_VALID` | Issue time is later than now plus the allowed clock skew. |
| `GRANT_EXPIRED` | Expiry is at or before now. |
| `GRANT_LIFETIME_TOO_LONG` | Expiry minus issue time exceeds the policy maximum. |
| `AUTHORITY_REVALIDATION_ERROR` | The revalidator raised an exception. |
| `AUTHORITY_STATUS_INVALID` | The revalidator returned a non-status object, no stable id, or bad timestamps. |
| `GRANT_REVOKED` | The revalidator reported `REVOKED`. |
| `AUTHORITY_STATUS_UNKNOWN` | The revalidator reported `UNKNOWN`. |
| `AUTHORITY_CONTEXT_MISMATCH` | The status is bound to a different envelope digest or policy version. |
| `AUTHORITY_STATUS_STALE` | The status is future-dated, expired, older than the maximum age, or valid for longer than the maximum age. |
| `REPLAY_STORE_ERROR` | The replay store raised an exception. |
| `GRANT_REPLAYED` | The nonce or request ID was already consumed. |
| `VERIFIED_ACTION_BOUND_GRANT` | ALLOW. The only allow code. |

## Adapter contract and a runnable example

The gate trusts three adapters that the deployer supplies. Their protocols are in `src/enforcer/proofs.py`, `src/enforcer/revalidation.py` and `src/enforcer/replay.py`.

- `ProofVerifier`: a `verifier_id` string and `verify_and_decode(proof: bytes) -> GrantClaims`. It must authenticate the proof and the issuer, and raise `ProofVerificationError` on any failure.
- `AuthorizationRevalidator`: a `revalidator_id` string and `revalidate(envelope, claims) -> AuthorizationStatus`. The status must be bound to `envelope.envelope_sha256` and the policy version, and must be fresh (see `GatePolicy`).
- `ReplayStore`: `consume(issuer_id, nonce, request_id) -> bool`, true exactly once. A store may also declare an `expires_at` keyword.

The script below uses fake adapters so it runs as is. The fakes accept one hard-coded proof and always say CURRENT, so they are unsafe for anything except this demonstration. It prints an allow, then a replay denial:

```python
import hashlib
from datetime import datetime, timedelta, timezone

from enforcer import (
    ActionRequest,
    AuthorizationStatus,
    AuthorizationStatusValue,
    Enforcer,
    GrantClaims,
    ProofVerificationError,
    SQLiteReplayStore,
)

NOW = datetime.now(timezone.utc)
SHA = hashlib.sha256(b"params").hexdigest()


def make_request(request_id):
    return ActionRequest(
        subject_id="alice", action="deploy:release", target_type="service",
        target_id="svc-1", request_id=request_id, parameters_sha256=SHA,
        policy_version="p1", evidence_sha256=None, schema_version=1,
    )


class FakeVerifier:  # NOT secure: accepts one hard-coded proof. Demo only.
    verifier_id = "demo/fake-verifier"

    def verify_and_decode(self, proof):
        if proof != b"demo-proof":
            raise ProofVerificationError("unknown proof")
        return GrantClaims(
            issuer_id="demo-issuer", subject_id="alice", action="deploy:release",
            target_type="service", target_id="svc-1", evidence_sha256=None,
            request_id="req-1", parameters_sha256=SHA, policy_version="p1",
            schema_version=1, issued_at=NOW, expires_at=NOW + timedelta(minutes=1),
            nonce="n-1",
        )


class FakeRevalidator:  # NOT an authority: always says CURRENT. Demo only.
    revalidator_id = "demo/fake-revalidator"

    def revalidate(self, envelope, claims):
        now = datetime.now(timezone.utc)
        return AuthorizationStatus(
            status=AuthorizationStatusValue.CURRENT,
            envelope_sha256=envelope.envelope_sha256,
            policy_version=envelope.policy_version,
            checked_at=now, valid_until=now + timedelta(seconds=20),
        )


with Enforcer(
    verifier=FakeVerifier(), revalidator=FakeRevalidator(), replay_store=SQLiteReplayStore()
) as gate:
    request = make_request("req-1")
    first = gate.execute(request, b"demo-proof", lambda: "deployed")
    print(first.action_invoked, first.decision.reason_code, first.value)
    again = gate.execute(request, b"demo-proof", lambda: "deployed")
    print(again.action_invoked, again.decision.reason_code)
```

Expected output:

```
True VERIFIED_ACTION_BOUND_GRANT deployed
False GRANT_REPLAYED
```

## Security boundary

Enforcer can gate only the callback routed through `execute`. It cannot prove that another code path, alternate repository, shell command, queue consumer, worker, or administrator cannot perform the same action without it. That requires tracing the actual consequential action consumer and testing bypass paths.

The `ProofVerifier` is a high-trust integration point. It must authenticate the issuer and verify that the issuer is authorized to grant the relevant action. The gate trusts the adapter's result; a permissive verifier defeats this prototype. The replay database must be protected from unauthorized writes. Constructing an `Enforcer` with a verifier but no `replay_store` raises `ValueError`; the implicit in-memory SQLite store applies only to the reject-all default, loses replay state when the process ends, and production integration must pass an access-controlled persistent store. A shared deployment needs a shared atomic replay store. The SQLite replay table records each grant's expiry (from 0.1.1; databases from 0.1.0 are upgraded in place) and `SQLiteReplayStore.prune(grace)` deletes only records for grants that expired longer ago than `grace`, which is safe because `authorize` refuses an expired grant before it consults the store. Records with no recorded expiry are never pruned, and nothing prunes automatically: running `prune` is the operator's job. Set `grace` to at least `GatePolicy.allowed_clock_skew`. `SQLiteReplayStore` keys a record by `(issuer_id, nonce)` and keeps `request_id` unique across the whole store, so once a grant is consumed (also when the callback then fails) a retry needs a new grant and a new request ID. A Python library inside a process is not a boundary against malicious code that can modify that process. An `ALLOW` consumes the grant, so call `execute` directly for the protected operation rather than running `authorize` as a preflight and then trying to reuse the proof.

The proof digest in a decision is a correlation/integrity reference, **not** proof that the content is true or that the issuer had authority. An `ALLOW` means only that these local checks passed for this callback path. It is not a constitutional verdict, a global permit, or a security certification.

## Action envelope v1

`ActionRequest` remains as a source compatibility alias for `ActionEnvelope`, but the old four-field constructor is no longer accepted. Callers must provide `target_type`, `parameters_sha256`, and `policy_version`; `evidence_sha256` is explicitly `None` when the applicable contract has no evidence digest. `target_id` is the stable target identifier only when the caller's trusted resolver defines it that way. No Sentinel OS mapping is implied.

The envelope serializes as compact UTF-8 JSON in the field order implemented by `ActionEnvelope.canonical_bytes()`, with Unicode NFC text, no leading/trailing whitespace in identifiers, explicit JSON `null` for absent evidence, and lowercase 64-character SHA-256 hex digests. Parsing accepts only that exact byte representation, exact v1 field set, and no duplicate keys. Callers must supply an already canonical action ID; Enforcer compares it exactly and does not alias or normalize action names. The parameter digest must be computed over action-specific canonical parameter bytes by the caller; Enforcer does not define parameter semantics or include parameter values in the envelope. The schema version, subject, action, target, evidence value, request ID, parameter digest, and policy version are all grant-bound. Grant timestamps, issuer, and nonce remain separately verified/checked and replay-bound.

This API change can break external callers. Update them to construct the complete envelope and ensure the verifier authenticates the same v1 fields before returning `GrantClaims`. No real consumer or production verifier was found in this repository.

## Authorization status revalidation

Every allow also requires a configured `AuthorizationRevalidator`, trusted to authenticate its own status source, to return a `CURRENT` status bound to the exact envelope digest and policy version. `REVOKED`, `UNKNOWN`, malformed or mismatched status, exceptions, expired status, future status beyond allowed clock skew, or a status older than the configured 30-second maximum all deny. The status validity interval may not exceed that same bound. The gate checks the status object's type, binding and times; it cannot check that the status came from an authority (`AuthorizationStatus` is an unsigned dataclass). The default revalidator rejects all checks; the bundled test fake is not an authority adapter. This seam does not establish a trust source, policy distribution, revocation protocol, or operational cache behavior.

`execute()` performs revalidation within its gate call immediately before replay consumption and callback invocation. A status may change after the check and before or during the external effect; this residual TOCTOU window is not eliminated by the local library. `authorize()` remains a permission decision that consumes the grant, not evidence that an action was attempted or completed.

## Observing a decision (0.1.1)

`execute(request, proof, action, *, on_allow=callback)` calls `callback(decision)` with the ALLOW decision after the grant is consumed and before `action`. Use it to record the decision even when `action` later raises, in which case no `ExecutionOutcome` is returned. It is not a veto: the grant is already spent. If `callback` raises, the exception propagates, `action` is not invoked, and the grant stays consumed (fail closed).

`Enforcer.describe()` returns identifiers and limits for deployment checks: the verifier and revalidator ids, the replay store's type and its own `describe()`, whether it records expiry, and the policy limits. A value that cannot be read is `None`, never a made-up answer. It is a description, not an attestation: a custom adapter can report whatever it likes.

## Reading the adapters (0.1.2)

`Enforcer.verifier`, `Enforcer.revalidator` and `Enforcer.replay_store` return the adapters the gate was built with. They are read-only properties (assigning to one raises `AttributeError`) and exist so a deployment check, or a caller that must verify the same proof again, does not have to read a private attribute. They return the live objects, not copies: they confer no new authority, but anyone holding a reference can call them, so treat them as you treat the gate itself.

## Optional CNS integration

The [CNS integration contract](docs/CNS_INTEGRATION.md) documents the optional ALPHA and OMEGA result adapters. The CNS package remains a caller-supplied optional dependency; Enforcer does not add a hard dependency or treat CNS gate results as authorization grants.

## Project One Ring relationship

The RACE investigation prompt is preserved at [`docs/PROJECT_ONE_RING_RACE_PROMPT.md`](docs/PROJECT_ONE_RING_RACE_PROMPT.md). The intended order remains: inspect the Constitution and real repositories, map the actual action paths, identify existing enforcement, and only then determine whether this prototype should be integrated, adapted, separated, or rejected.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`docs/IMPLEMENTATION_BACKLOG.md`](docs/IMPLEMENTATION_BACKLOG.md) for the current boundaries and known gaps.

## Repository map

| Path | What it holds |
|---|---|
| `src/enforcer/gate.py` | `Enforcer`, `GatePolicy`: the check order, `authorize`, `execute`, `describe` |
| `src/enforcer/models.py` | `ActionEnvelope` (alias `ActionRequest`), `GrantClaims`, `Decision`, `ExecutionOutcome` |
| `src/enforcer/proofs.py` | `ProofVerifier` protocol and the reject-all default |
| `src/enforcer/revalidation.py` | `AuthorizationRevalidator` protocol, `AuthorizationStatus` and the reject-all default |
| `src/enforcer/replay.py` | `ReplayStore` protocol and `SQLiteReplayStore` |
| `src/enforcer/cns_integration.py` | optional CNS adapter, not imported by the package |
| `tests/` | the unit tests |

Also: [`docs/DECISIONS.md`](docs/DECISIONS.md), [`docs/stage-gates/`](docs/stage-gates/README.md), [`docs/STAGE3_ACTION_CONSUMER_CONTRACT.md`](docs/STAGE3_ACTION_CONSUMER_CONTRACT.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md) and [`LICENSE`](LICENSE) (Apache-2.0).

## Human approval boundary

Local source and test commands operate on this checkout. Repository publication does not authorize a production deployment, select a trusted issuer, establish protected-policy authority, or make constitutional changes.
