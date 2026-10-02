# N8 Runtime diagnostic recovery — root cause NOT RESOLVED

Base51db703, v0.3-s1.2. N7 sealed COMPLETE; N8 NOT COMPLETE;
N9+ NOT_STARTED. No target attach/smoke/N8 acceptance matrix was executed.
The cleanup candidate was not redesigned. Product runtime.cpp and the strict
runtime_tests.cpp assertions remain byte-unchanged.

## Exact original binary and evidence limitation

Original runtime_tests.exe SHA256:
ddd5173e47f517bac5acc23b6203e19de28c11956e67fe0528b58e7c20a479c2.
Same path, same original CTest working directory, unmodified default test order.
The old binary has no Observer-result/retry persistence interface. Its original
regression07 failed internal Observer JSON/native error cannot be recovered from
the saved stdout. Same-binary runs preserve identity through the original held
handle, exact hash, stdout/stderr, Win32 identity query results and OS exit1/0.
They explicitly mark internal JSON/retry details UNAVAILABLE, never fill them
from a different binary or infer an old error from a later result.

Two distinct TEST_ONLY builds add report persistence and five Win32 API
forwarders, plus retry-entry notes, to an independently generated translation
of the unchanged runtime.cpp. Each API is called once, original return/LastError
restored; no retry/selection/limit changes. Whole original strict test bodies are
included unchanged. Build manifests bind source/SDK/core/compiler/binary hashes.
The returned actual Observer JSON and complete diagnostics are saved before
assertions, together with case/order/fault state, snapshot/retry results and
timing. External runner binds the actual diagnostic binary SHA and held-handle
identity/exit to each captured observation. Diagnostics add timing/IO overhead;
these binaries are not the original binary nor REAL_OS trace acceptance.

## Proven independent harness condition

same-binary-isolated01:5/5 strict failures with hidden console creation.
startup-overlap01/old:30/30 strict failures with the same binary plus one existing
no-target helper. Their failure is extra-process/module counts, not the original
unexpected partial. Diagnostic hidden runs confirm a real conhost.exe child
whose parent is the test PID. The Observer correctly includes it; observations
are complete when both processes are observable. Unit assertions assume one
process and their injected retry/module-limit cases assume one selected process.

Only changing the own test process to DETACHED_PROCESS: same original binary
5/5PASS; diagnostic2/2PASS, actual Observer process list contains only self.
No assertion or runtime code changed, and no console/target process was killed.
This is causal evidence for the independent single-process harness assumption.
It is NOT causal proof of the original regression07 unexpected partial.
No permanent runtime-test orchestration change has been adopted on that basis.

## Original partial remains unexplained

Both exact original isolated CTest runs PASS. Original fourteen-group order
replayed into a fresh evidence directory, with a single existing exact-hash
pinned no-target helper: diagnostic fourteen groups PASS. Repeat with the lower
overhead diagnostic and original two archived mechanical compile failures
concurrently: fourteen groups PASS; both original compile failures reproduced.
Fifteen additional lower-overhead hidden diagnostic runs reproduce the console
count failure but not the two unexpected partial observations.

No captured unforced observation yielded the original unexpected partial.
Therefore no specific nativeError, snapshot/retry failure, test-order/global
state conflict, resource-pressure condition, stale identity or console-startup
race is established as its cause. Possible explanations remain hypotheses.
New PASS results do not overturn or rewrite regression07 FAIL.
Root cause resolved=NO; before/after proof for the original partial=NOT_RUN.

## Separately repaired mechanical names

GroupEngine local variable cancelled renamed cancelledGroup; existing bool
cancelled unchanged. Host calls use initialAccepted/windowAccepted. Both pinned
compiler /Zs syntax checks PASS in mechanical-syntax01. No native execution or
link/current final focused PASS is assigned by that check. Earlier failed build
records remain. These name fixes are not any runtime/cleanup/native-stall cause.

## Boundary and next precise action

Current blocker: no actual reproduction with the original partial diagnostic.
Do not perform more acceptance retries or claim the proven console condition
resolves it. Capture the next actual unforced unexpected partial with the saved
diagnostic/report/API sink and exact concurrent helper/process ledger; use that
record to establish a minimal causal condition. Original same-binary runs have
an unavoidable internal-observability gap; diagnostic results must stay distinct.
If such a record reveals product regression/safety/conflict, STOP for review.

Until root causality is established, final native/pump focused, current full
affected regression gate, rebuild/audit and COMPLETE pre-attach gate are NOT_RUN
as closure steps. No smoke/attach. All original runtime/compile failures,
TR028 FAILx2/native stalls/N7 INTERNAL, ACK defect and N5 legacy UCRT gaps retained.
