# N9 report-admission recovery — mandatory STOP

N7/N8 remain sealed. N9 NOT_COMPLETE; N10+ NOT_STARTED. No target attach,
smoke, audit or COMPLETE gate was executed. Dirty source and all earlier
FAIL/PASS records are preserved. The WIP checkpoint is 0b880d9 (build05 only),
local/origin/remote equal; the later implementation below is UNCOMMITTED.

## Actual current result

- build08 PASS: compilation only.
- admission-wiring-02 PASS: one TEST_SEAM case /16 assertions.
- report-admission-focused-01 FAIL: source hashes unchanged during execution.
- Two completed cases pass: escaping47 assertions; aggregate/digit/reference/
  idempotency2335 assertions. These do not close the whole suite or whole TR.
- Binding-failure case has19 successful assertions followed by uncaught
  `Unavailable/failed binding invented coverage`.
- XML then opens Ready allocation/preview exception case without completing it.
  Owned test PID2376 exits3221225477 (0xC0000005). XML is incomplete, stderr empty.
- No causal crash stack is available. Do not label this a Windows target crash,
  native/backend failure, or proven product-regression root cause.

## Separate observations; no conflation

The failing fixture explicitly opens a normalized window and then submits
HOOK_INSTALL_FAILED for the same binding. The current model marks that binding
failed and keeps the previously accepted window; the final validator forbids
windows on failed/unavailable bindings. Review the legality/timing of this
TEST_SEAM before deciding whether a fixture or producer fix is appropriate.
Do not weaken the validator or discard the old window.

The draft's noexcept discard/committed paths reconstruct `Plan{}`. Plan owns a
std::map. Pinned MSVC map default construction reaches xtree's sentinel allocation.
The attempted assumption that this was a nonallocating reset is wrong. Strong
exception safety/nonallocating commit is not established. This source fact is
not a replacement for the missing access-violation stack.

Current wiring/projections/transaction receipts/resident accounting are draft.
The upper-bound scaffold, terminal reserve, default-path equivalence, allocation
safety and complete admission matrix must not be called validated. Remaining
suite cases (including exact/+1, terminal, metadata and Ready refusal) did not
complete. Boundary02/regression03/affected N8 shared regression/audit/gate are
NOT_RUN. Never overwrite focused01 with an isolated rerun PASS.

## Recovery entrance

1. Inspect this exact test failure and the current contract/model/fixture timing.
2. Obtain causal evidence for the owned test process AV; no target attach.
3. Prove nonallocating receipt cleanup/commit and strong exception guarantees
   with the actual pinned containers and allocator-failure seam.
4. Preserve this FAIL, build a fresh source/binary identity, then run new wiring
   and complete focused evidence before boundary02 and full regression03.
5. Keep48MiB/32KiB/raw16MiB/normalized32MiB, schema, native/backend/Job/queue/
   timeout/policy, old facts and N7/N8 sealed boundaries unchanged.

Exact current source, binary/evidence hashes and next action are in
recovery-state.json. source.diff contains tracked changes; the manifest also
lists the three new source/test/runner files whose actual contents remain on
disk. Pinned library hashes are in pinned-library-hashes.json.

Three automatic-review connection errors are separately recorded in
../admission-approval-infrastructure-02/result.json as COMMAND_NOT_EXECUTED /
APPROVAL_INFRA_FAILURE. The later scoped exec_command mutations received normal
approval; those infrastructure errors are not build/test/gate FAIL.
