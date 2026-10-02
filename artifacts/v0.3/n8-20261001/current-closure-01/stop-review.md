# N8 mandatory admission STOP — current regression closure

N7 COMPLETE / sealed. N8 NOT COMPLETE. N9+ NOT_STARTED.
Recovery base 1f43f90; no target attach or smoke in this phase.

## Actual new results

- Current native-focused09 build/test PASS, pinned own context and shared
  cancellation/ownership/cleanup tests; no target attach.
- Current pump-proof06 ten actual private-pipe OLD/NEW cases PASS. This includes
  complete ordered individual ACKs/native close/deinit/terminal ACK/exit proof
  and negative cap/ACK/deadline cases, not historical preparation repair.
- Current default07 no-target seven policy/Job cases PASS; default08 fresh
  stage audit policy seven cases PASS on its new exact SHA.
- Final-source regression09: 14/14 PASS. Final focused RUNTIME-UNIT PASS.
  Both final diagnostic runs use SHA
  e990543eafa4e272f81fcc768f7ffdec120ab1a5cdb2c01cbe56109d7aabe289,
  each persists 26 actual Observer results/API/retry arrays. Strict test body
  and product runtime.cpp unchanged; launch DETACHED_PROCESS.
- Earlier current regression08 14/14 PASS belongs to its own diagnostic SHA;
  it is retained separately and not assigned to the final regenerated binary.
- Default08/probe08/host09 builds PASS. Exact manifests and hashes retained.
- Current scoped source/binary/policy/provenance stage-audit04 PASS357inputs;
  this is explicitly NOT a COMPLETE pre-attach gate.

## Mandatory STOP

Fresh complete gate: **FAIL**, completeness=INCOMPLETE. Failed at
tools/AuditN8Complete.py line100, first isolated probe variant admission:

```
assert ('/DANALYZER_TRACE_LIFECYCLE_FIXTURE' in manifest['command']) == (destination == 'probe-worker')
```

The new audit incorrectly assumes a compile macro that the approved actual
build does not use. tools/BuildFridaWorker.py lines81–105 instead prepends the
fixed tests/trace_lifecycle_profile.js descriptor, emits trace_agent_embedded.h
with exact script hash and fixedAgentVariant=N5_TEST_ONLY_LIFECYCLE, and records
those generated/descriptor inputs in worker-build.json. Both native variants
compile with ANALYZER_N3B_BRINGUP. Default has19, isolated has20 fixed entries.

This is a new **gate implementation defect**, not proof of a product/native
policy violation. It is also not a passing admission: remaining isolated policy,
binary/default-isolation/fixture/unmap/exit checks in this COMPLETE script were
not reached. No gate rerun or product repair follows this mandatory FAIL.
pre-attach-gate.json retains FAIL/INCOMPLETE and401 inputs checked before stop.

## Exact recovery condition

Review/correct only the mistaken gate isolation predicate to check the actual
approved generated descriptor/header/script/hash and binary marker mechanism.
Do not invent/add the nonexistent macro to native builds, change default scope
or use scoped audit to bypass full admission. Preserve the failed gate and its
source/version. Execute a NEW complete audit directory/gate record after the
specific STOP is cleared. Source drift must be re-bound; affected tests/audit
only, no automatic N7 reopen. Only COMPLETE PASS permits owned x64 smoke, then
x86 PASS and the formal N8 matrix. The small-smoke/held-handle scripts saved here
have not executed REAL_OS; no acceptance PASS is assigned to them.

## Historical boundaries

regression07 FAIL/unexpected partialx2 remains permanently; historical native
error is unrecoverable, rootCauseHistoricalPartial=UNKNOWN. Per current user
decision and new current14/14 PASS, label UNRESOLVED_HISTORICAL_TRANSIENT; do
not rewrite it PASS or claim console/conhost explains the original partial.
The independent conhost harness mechanism and original binary retention are
recorded separately. Mechanical test name fixes are not runtime/native fixes.

TR028 historical FAILx2, native preparation stalls, original ACK-backpressure,
compile failures, consumed INTERNAL diagnostic and N5 legacy system-UCRT
BLOCKED/historical FAIL remain. Limits2s/10s/absolute3s, all caps/thresholds,
one worker, pinned native init/backend, Job and safety/schema/spec unchanged.
