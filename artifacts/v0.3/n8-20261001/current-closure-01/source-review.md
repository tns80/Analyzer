# N8 current source / build admission review

Recovery base: 1f43f90, v0.3-s1.2. The user's current recovery decision
removes historical partial reproduction as a prerequisite. It does not change
V03-S1.2, N5-AMEND-A/B-20260930, contracts, schema or frozen thresholds.

The independent console/conhost proof and original regression07 FAIL remain in
runtime-diagnosis. rootCauseHistoricalPartial remains UNKNOWN. No current PASS
is assigned to the old binary/run. Current 14-group closure has its own logs,
binary hashes and raw actual Observer/API/retry persistence.

The only new runtime changes are TEST_ONLY persistence and orchestration:
CMake builds the existing strict runtime_tests.cpp body through its diagnostic
main and generated translation. Generation forwards each Win32 call once,
restores GetLastError and notes the original retry loop entry. The source body
and product runtime.cpp remain unchanged. DETACHED_PROCESS establishes the
single-process self-fixture premise without hiding conhost or changing tree
semantics. The runner propagates strict assertion/exit/sink failures, saves
actual returned reports before assertions, and finally retains OS exit state.
Generation is content-stable so a no-op configure does not silently relink it.
The diagnostic target is inside BUILD_TESTING only; default worker/analyzer
contain no diagnostic sink, marker or public option. It is not a dist asset.

Mechanical cancelledGroup and initialAccepted/windowAccepted corrections are
test-source fixes already preserved at the recovery checkpoint. They do not
explain historical runtime partial or native stalls. The bring-up host builder
now records the complete local header closure; this is provenance only.

The existing N8 bounded pump candidate is retained unchanged. Actual private
pipe/pump OLD/NEW proof exercises host client, wire codec, per-frame ACK,
batchSequence, count/byte cap and Job-before-resume. It requires all delivered
frames to receive their own ordered ACK, actual native close/deinit and terminal
ACK/exit within the fixed absolute deadline. Negative ACK/cap/deadline paths
remain failures. The candidate does not establish a historical preparation
root cause. No normalized ready/coverage/event/sessionStopped is injected in
that raw proof. Native focused tests exercise same pinned own context,
cancellation, task lifetime and shared GroupEngine ownership without attach.

Production remains default fixed19. Approved isolated probe is fixed20 with
the same implementation and independently named API, not system UCRT lifecycle.
Source/build admission verifies exact compiled scripts and TEST_ONLY isolation.
Pinned native source, source lock, SDK, compiler, helper/agent binary closure,
policy and notices are checked against unchanged provenance records. Only
explicitly superseded worker/build/policy-test inputs are re-audited. There is
no stock fallback or PATH backend search. Fixed asset hash/version/policy
admission remains fail-closed.

Safety: one worker, one pinned local backend, per-target engine slots4, held
identity, registration ACK/barrier, fixed C/prefix16/no refill, individual ACKs,
queue256/512KiB, all existing resource caps, attempt2s/preparing10s/absolute
cleanup3s. Worker starts suspended, enters and verifies kill-on-close Job,
then resumes with exactly two inherited pipe handles. The rejected Job-gate
move was never applied. No changes to native initialization, elevation,
runas/UAC, debug privilege, permission retry, target ACL, target suspension or
kill, returns/arguments, timezone/time/TZ/environment/registry or user script/
DLL/address/profile interfaces. The owned-fixture launch/initial-DACL denial
oracle remain test-only and within their existing authorization.

Fresh admission includes default/probe exact native inputs, both no-target
policy/Job proofs, worker/host PE imports/dependencies, fixed fixture hashes,
dual-architecture independent unmap/reload/heartbeat/held-handle exit oracle,
current focused proofs and 14 regressions. Scoped stage audits are inputs,
never themselves COMPLETE gates. No target attach occurs in the gate.

The N8 held-handle fixture wrapper reuses the independent existing calls and
teardown observer. Marker absence cannot manufacture exit0. It observes the
same original process handle, records q and OS query results and never kills
the target. Small smoke must check this final independent evidence as well
as actual attach/registration/barrier/event/cleanup and business-control data.

N7 remains sealed COMPLETE. N8 formal mandatory REAL_OS/failure matrix is still
NOT_RUN and N8 is NOT COMPLETE at this admission step. N9+ NOT_STARTED.
Historical TR028 FAILx2, native stalls, original cleanup ACK-backpressure,
regression07 partialx2, compile failures and N5 legacy UCRT BLOCKED/FAIL remain.
