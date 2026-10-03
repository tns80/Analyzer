# N9 report-admission mandatory STOP

Fixture recovery remains PASS: checkpoint5cfceec, new current affected-regression02
9/9 PASS. Original regression01 FAIL is retained. N7/N8 sealed; N9 NOT_COMPLETE,
N10+ NOT_STARTED. No N9 audit, COMPLETE gate, smoke or target attach.

Current Build04 analyzer_test_core.lib was linked without rebuilding or changing
product source. Its exact hash, original source inputs and pinned compiler are
recorded in result.json. The probe reads its own current Observer identity only;
all trace bindings, forwarders, callers, generations and events are TEST_SEAM.
The opaque large strings exercise admitted UTF8 field sizes and JSON escaping.
They do NOT claim real Windows export paths, successful forwarder resolution,
actual loader lifecycle, Frida callbacks or real API calls. No fixture ABI,
product option, arbitrary user input or target operation was added.

Observed:64 bindings and1200 events retained;1201st record refused by existing
raw budget. normalizedBytes=23290488 (<32MiB), rawJsonBytes=16773880 (<16MiB),
bindingJsonBytes=17353258, aggregateJsonBytes=15679387. Trace object alone is
49808957bytes; aggregate TraceEvidence and Finding references are additional.
Existing final producer throws exactly `Trace appended JSON hard limit`. It
returns no Result. The actual existing validator reaches its final size check,
not a preceding type/hash/generation/reference/static-preservation rejection.
Old prior facts and accepted model event count remain unchanged in memory.
That is not proof that the CLI can return a legal failure report preserving them.

Formal spec section8 requires trace appended JSON<=48MiB including raw, aggregate,
evidence, coverage; reserve32KiB before budget exhaustion for state/diagnostics;
stop new collection and preserve old facts. Final oversized-JSON rejection is
correct as a defensive validator, but the producer has no prospective resource
admission protecting that result. This capacity counterexample proves the
current admission mechanism gap, not a real fixed-backend stall or target fault.
No claim is made that this synthetic chain can occur on this local Windows.

Minimum repair seam to review: N9 derived-output byte accounting before new
validated registration/event/coverage facts become irreversibly owned and ACKed,
using the SAME SessionModel and its existing budget/loss/terminal policy. Account
UTF8 escaping, aggregate headers+eventIds, TraceEvidence, Findings references,
coverage and diagnostic reserve; duplicates do not consume again, rejected
transactions do not consume, admitted facts cannot be removed to meet48MiB.
Keep default N7/N8 behavior and binary evidence sealed; any actual shared
semantics change requires the user's stated STOP/review. No implementation
candidate or contract/backend impossibility has been proved here. No second
state model, lowered/raised limit, timeout/queue/Job/native/schema change, old
fact truncation or synthetic timestamp is acceptable.

Pending after this mandatory STOP: explicit bounded repair continuation, actual
producer old-facts/partial proof, focused tests and affected regressions, then
source/contract/binary audit and fresh N9 COMPLETE gate. Whole TR038/039 and
N9 remain incomplete. This does not reopen N8 or replace its results.

Historical N5 UCRT gap, N7/native stall/ACK defect, N8 UNKNOWN/compiler/gate/
controller failures, N9 compile failure and regression01 remain untouched.
