# N8 PARTIAL — small-max recovered; TR031 mandatory STOP

Base0d4f1b1, v0.3-s1.2. N7 COMPLETE/sealed. N8 NOT_COMPLETE; N9 NOT_STARTED.
V03-S1.2 + N5-AMEND-A/B-20260930 unchanged. Product/native/default worker,
fixture ABI, schema/contract, 2s/10s/absolute3s, queues, policy/Job and thresholds unchanged.

## Supported workload and reader proof

Fixed TEST_ONLY workload is call GetLocalTime 7 4 null. Independent successful
call rows/completion prove28 actual calls/four TIDs, clock-bounded business output,
LastError0x5a123456 and errno0x1234. Repeated commands in focused proof independently
accumulate56 completed calls; no arbitrary repeat count is a new product requirement.
The clock oracle additionally invokes TzSpecificLocalTimeToSystemTime, so maxEvents4
applies to all entries, not necessarily four GetLocalTime entries. Actual event/
aggregate/binding/provenance references and per-batch ACK admissions are verified.

ReaderCapture owns each stdout/stderr log through EOF and join, then closes.
Primary, reader, fixture teardown and controller/target held-OS observations are
separate. Actual command/replies persist before error propagation. Held handles
are original throughout, never reopened by PID. Focused02 PASS10 includes actual
x64/x86 supported/repeated/rejected commands, old closed-file reproduction, primary
fixture exception plus teardown failure with live reader, parse-error persistence,
EOF/join/close ordering and unchanged compiled maxEvents4 controller self-check.
Rejected1000 still explicitly exits4; expected unattached negative test is not a
target-safety or max-events REAL_OS PASS. Focused01 PASS10 had a Python stdin-close
finalizer warning; it is preserved. Explicit stdin-close outcome persistence
resolved that independent teardown issue in final focused02.

Stage07 PASS362; isolation self-check PASS15; new COMPLETE gate04 PASS586.
TR037 small-max-x64-02 / small-max-x86-01 PASS: independent28 calls, retained4,
honest known-lower-bound/unknown loss, accepted prefix, truthful partial,
cleanup complete/worker0, post-detach business/heartbeat, readers EOF/join and
original held target OS exit0. Original small-max-x64-01 FAIL and gate02/03 are
byte-identical to0d4f1b1. Current extra x86 preparing/recording cancellations and
dual-arch backend-missing subscenes PASS. Component results do not automatically
close whole TR032/036/037 or N8.

## New TR031 mandatory failure

Fixed exit oracle reuses existing TEST_ONLY controller, Tree oracle and original
fixed tree executables with same product coordinator/worker. No new runtime/native
input. Unattached exit-focused01 PASS3 establishes both-arch root natural exit,
descendants still executing business/heartbeat, held-handle teardown and fixed
case rejection. Tree source/binary hashes match approved asset provenance; sealed
N7 acceptance is not rerun or transferred to N8. Stage08 PASS364, isolation
self-check15 PASS and fresh COMPLETE gate05 PASS635 include tree asset PE/import
and all existing admission/policy/unmap/exit/provenance checks.

TR031 root-before-prepare-x64-01 FAIL. Actual sequence: frozen(C3), independent
root q/held exit0, prepare sent, stopRequested(parent_exit), prepared. New oracle
incorrectly asserted immediate detached and sent no further command. Existing
controller then waited its own10s command observation and reported
owned TEST_ONLY controller command missing. Prepared does not itself prove
recording; pending cleanup must be driven to terminal without fabricated facts.

Actual saved snapshot: final failed, events0, targets0/excluded3 PROCESS_EXITED,
actual command-missing BACKEND_UNAVAILABLE driver error, cleanup unconfirmed,
worker exit4. Preserve these actual failed-run observations; they do not establish
a product PASS or a native stall root cause. All five owned targets have held OS
exit0; post-detach business controls were not reached in this failed cell.
Do not label the whole cell target-safety PASS. Controller/reader/teardown facts
persist independently. No further target attach occurred after this FAIL.

## Resume condition

Keep N8 incomplete. First correct/prove TEST_ONLY preparation/stopping handshake
and pending close/terminal drainage on actual control/pump paths. Preserve product
budgets, backend, safety and normalized semantics. Rebind affected source hashes,
focused checks/audit and a fresh COMPLETE gate before retrying only this failed
TR031 scene. Other root/child exit scenes and whole-N8 mapping remain NOT_RUN.
No N7 reopening/N9. Historical regression07 partialx2/root UNKNOWN, compile failures,
TR028 FAILx2, native stalls, original ACK defect and legacy UCRT BLOCKED/FAIL remain.
