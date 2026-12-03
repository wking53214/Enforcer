# Stage gates

The agreed implementation sequence for Enforcer upgrades and the tests each stage must show before the next one starts.

- [IMPLEMENTATION_ORDER.md](IMPLEMENTATION_ORDER.md): stages 0 to 6 and the final gate.
- [ACCEPTANCE_TEST_MATRIX.md](ACCEPTANCE_TEST_MATRIX.md): acceptance and adversarial tests per stage.

Both come unchanged from the Codex upgrade pack v2 of 2026-10-27, which existed only as a zip on the owner's machine. The
rest of that pack (the Codex prompt, README and baseline) and the earlier upgrade bundle are kept as history in the
private Graveyard, `Enforcer/2026-12-03-codex-upgrade-packs`.

Current status: Stage 3 is blocked until a real action consumer exists; see
[the Stage 3 action consumer contract](../STAGE3_ACTION_CONSUMER_CONTRACT.md) and ENF-001 in
[the implementation backlog](../IMPLEMENTATION_BACKLOG.md).
