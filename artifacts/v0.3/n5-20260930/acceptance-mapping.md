# V03-N5 acceptance mapping — BLOCKED

States use PASS / FAIL / BLOCKED / NOT_RUN / NOT_APPLICABLE. Partial component PASS is not whole-TR PASS. Historical N4 evidence is retained, not reclassified as N5 REAL_OS evidence.

| TR | N5 mandatory result | Actual evidence and remaining requirement |
|---|---|---|
| TR-007 | NOT_RUN as full N5 profile | x64 host → x86 target minimal GetLocalTime and one preloaded _localtime64 call PASS on their recorded older N5 hashes. PID/ticks/pointer width, same lease, cleanup and natural exit match. Full dual-architecture profile remains NOT_RUN. Historical N3B minimal PASS unchanged. |
| TR-008 | NOT_RUN | Nine Win32 dual-architecture 1/7 real matrix not executed. GetLocalTime one-call smoke both architectures and full-profile one-call x64 PASS. Independent unattached oracle covers all nine × both architectures × 1/7/4-thread; this is not hook PASS. |
| TR-009 | NOT_RUN | Ten UCRT dual-architecture 1/7 real matrix not executed. Preloaded _localtime64 one-call x64/x86 PASS. x64 raw retains real nested _localtime64_s, _get_timezone and GetTimeZoneInformation. Unattached ten-export ABI/oracle PASS does not pass this TR. |
| TR-010 | BLOCKED | Unattached /MT static/inline surface and UCRT absence oracle exists; actual trace-time initially-missing precondition fails because native dependencies load UCRT before the script. Attached zero/static limitation case NOT_RUN. No fake unavailable bindings or force LoadLibrary. |
| TR-011 | NOT_RUN for required real matrix | Controlled null/non-null classification PASS and independent valid-input oracle PASS for all five pointer APIs, both architectures. Full real pointer-context acceptance NOT_RUN. No structure-value collection. Existing N4 normalized context PASS unchanged. |
| TR-012 | NOT_RUN as whole TR | Controlled aliases, API-set mapping, forwarder chain, loop, 8-hop limit and unknown-chain preservation PASS. Actual dual-architecture system export dumps and fixture-loaded API-set mapping exist. Full trace resolution validation across real exports/controlled aliases still incomplete. |
| TR-013 | NOT_RUN as whole N5 TR | Same-address one-listener/sorted ambiguity controlled tests PASS. Selected real _localtime64 nesting is preserved. Whole profile double-listener/alias/nesting real validation not executed. N4 normalized/caller facts remain PASS. |
| TR-016 | NOT_RUN for N5 required profile | Independent unattached 4-thread × N=5 oracle PASS for each API/context. Full real four-thread profile acceptance NOT_RUN. Nine affected CTest groups pass; historical N4 real caller/thread matrix PASS is not a new profile run. |
| TR-034 | BLOCKED | Model/agent TEST_SEAM missing/no-window, ACK-before-reference, late registration, close, same-address reload/new IDs/generations and old-generation rejection PASS. Two actual lifecycle attempts FAIL before generation 1. Required real unload/reload/window closure not reached. N8 full hook-failure matrix remains NOT_RUN. |

Focused evidence: normalized 19 cases / 375 assertions ([log](normalized-after.log)); resolver/profile [PASS](profile-seam.log); actual fixed agent VM lifecycle/ABI/alias [PASS](agent-seam-after.log); caller six-check [PASS](caller-seam.json). TEST_SEAM proves those paths only.

Required affected regression: nine CTest groups **PASS**, zero failures/skips ([JUnit](regression/ctest-results.xml)). Full required real caller/aggregate/identity regression after the final diagnostic build is **NOT_RUN**, because further attach stopped at the lifecycle blocker. No N12 final regression or performance acceptance is claimed.

Independent unattached oracle: **144 cases PASS**, with both fixture hashes, actual outputs/returns/errors/TIDs, load/free/reload, heartbeat and natural exit: [result](oracle-unattached-final/result.json). The current real driver checks call counts, identities, contexts and cleanup; exhaustive paired business-output/error comparison under hook remains uncompleted. Product trace never consumes the fixture oracle.

Actual preliminary sessions: six PASS, two FAIL, all recorded target exit codes 0. Per-run results retain their own binary hashes; earlier PASS runs are not assigned the final diagnostic worker hash. [bootstrap-stage-x64](bootstrap-stage-x64/result.json) is the sole newest-diagnostic-build positive real session. No target crash or safety bypass is reported. N5 COMPLETE is forbidden by the BLOCKED and NOT_RUN mandatory requirements above.
