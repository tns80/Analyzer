# N8 PARTIAL — mandatory regression STOP

Recovery base:622d342, branch v0.3-s1.2. N7 COMPLETE/sealed;
N8 NOT COMPLETE; N9+ NOT_STARTED. REAL_OS target attach and complete
pre-attach gate remain NOT_RUN. No new target attach occurred.

## Proven cleanup scheduling result

pump-proof-05/manifest.json:10 no-target actual private-pipe cases PASS.
The actual Worker pipes, suspended-before-exact-Job startup, codec,
batchSequence and individual ACK path execute the production pump template.
OLD is the exact622d342 pump source, with only a TEST_ONLY raw terminal-opcode
adaptation after actual owned close/deinit. No normalized ready/coverage/event/
sessionStopped is injected. Native operations use our own pinned managers and
the shared owned-task/cancellation/backend classes; they do not attach targets.

Identical12ms requested ACK latency: OLD63/120 ACKs before the absolute3s limit,
cleanup FAIL; NEW120/120 ACKs,6/6 native operations joined, actual shared close/
deinit, terminal raw ACK and worker exit0 in2462ms, repeat2430ms. Fast1933ms.
Each successful delivered frame, including describe and terminal, has its own
valid ACK. Strict FIFO, two in-flight frames (the existing protocol maximum),
combined queued/in-flight256record/512KiB caps, wrong ACK and actual deadline
expiry proofs PASS. A40ms/frame case still fails complete cleanup truthfully;
earlier native completion alone never becomes PASS.

Candidate: bounded headroom polling, one callback per engine poll, at most four
incoming commands per turn, no unconditional sleep after actual wire progress.
Owned task joining, callback budget release and control-ACK guards preserve
cleanup ownership. Event credits remain separate so a stopping live agent can
drain. No budget/selection/Job/backend/native-init/policy change. Default source
compiles out INTERNAL/raw proof markers and raw opcode. This focused proof does
not establish or repair the historical preparation stalls, and does not assign
whole TR-035/036/037 or REAL_OS PASS.

## Current mandatory failure and unknowns

regression-07.xml/log:13/14 groups PASS; RUNTIME-UNIT FAIL.12cases:10PASS/2FAIL;
300assertions:298PASS/2FAIL. RT-003/013/022/023 own identity/snapshots and
RT-014/015 retry baseline returned runtimeObservation.status=partial when
complete was required. The old tests did not save the failed Observer JSON/
native diagnostics, so the underlying Windows failure is UNKNOWN. Concurrent
no-target work was running, but concurrency is not a proved cause. No change
to src/runtime.cpp or tests/runtime_tests.cpp. Do not discard the failure or
weaken the complete assertion.

Current failed runtime_tests.exe SHA256:
ddd5173e47f517bac5acc23b6203e19de28c11956e67fe0528b58e7c20a479c2.
Default07 worker SHA256:
b9effda7b62a7a0cc71e49f3f0627e75fa10783a24b5ce2e077276a8088216ec.
Group host SHA256:
db82e4f6cc9ed348592cb3a2271ab9d70385c19206fa2be0be61ebd06f1cc1ad.

Earlier regression06 PASS14groups / scoped stage-audit03 PASS344inputs retain
their exact earlier hashes. That audit predates the control-ACK guard addition;
it is neither current nor a complete pre-attach gate.

## Unfinished local test-build work

Native-focused08 compilation FAIL: new GroupEngine identifier cancelled
collides with existing const bool cancelled; execution NOT_RUN. Native-focused07
PASS remains limited to its earlier inputs. Host08 compilation FAIL: new calls
ready/coverage must use existing InitialCoverageBarrier::initialAccepted/
windowAccepted. Host07 PASS uses its preceding source. These local test-source
errors are preserved as unfinished work, not described as native stall causes.
The new test-host change reuses the current barrier and immutable stop+3s helper,
but is not compiled/passed and is ineligible for attach.

## Recovery conditions

After the mandatory-failure recovery decision: persist the complete failed
own Observer report/diagnostics, diagnose the two partial results using the
exact binary, preserve this original failure, and fix only a proved cause.
Do not weaken Observer retry policy/semantics, assertions or thresholds.
Separately fix the two test-build names, rerun final native/pump focused and
14affected regressions, rebuild/hash/audit, then establish a fresh COMPLETE
gate over default/probe/host/dual-arch fixture/oracle closure. Only PASS permits
small owned x64 then x86 smoke and the formal N8 matrix.

All whole N8 mandatory acceptance remains NOT_RUN. No N7 reopening/18-candidate
run/N9. Historical TR028 FAILx2, native stalls, consumed N7 INTERNAL diagnostic,
original cleanup ACK-backpressure and N5 legacy system-UCRT BLOCKED/FAIL remain.
No contract/spec/amendment/schema/native initialization/privilege/Job/queue/
timeout/frozen-threshold change. This checkpoint is PARTIAL only.
