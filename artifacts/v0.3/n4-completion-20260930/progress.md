# N4 remaining implementation — 2026-09-30

Baseline: `82e4d23`, branch `v0.3-s1.2`, initially clean. N2, N3A, N3B and the approved N4 threshold freeze remain their historical completed checkpoints. Full N4 is not yet complete; N5 NOT_RUN.

Current work: add normalized retained-event aggregation and finish caller/thread matrices using only GetLocalTime in owned fixtures. The additional normalized source is linked through CMake; no V0.1 static or V0.2 Observer interface redesign is needed. Because the shared library build inputs change, run the affected normalized focused tests and all existing 12 CTest regression groups on a new build. Preserve historical build/evidence directories.

Before any new real instrumentation, rebuild only changed worker/host/fixtures and bind the incremental reachable-source/import/dependency audit to their actual hashes. Native Frida core/helper/agent and policy build remain unchanged unless evidence proves otherwise. Do not reuse the previous worker/host hash for a changed binary.

Status: implementation in progress; new focused tests, regression, real caller/thread matrices and N4 checkpoint NOT_RUN. Frozen performance limits and all target safety limits unchanged. No N5 entry until N4 passes.

## Final validation

N4 PASS; see n4-result.json and V0.3_IMPLEMENTATION_STATUS.md current section. The earlier paragraph is the preserved start state. Regression 12/12; normalized 18/342; JS source TEST_SEAM six checks; no-target seven checks; both architecture no-attach fixture oracles; eight REAL_OS caller/thread/reload/unmapped sessions; current x64 REAL_OS denial negative all PASS. N3A native binaries and freeze untouched. No product FAIL/BLOCKED remains at this package boundary. N5/full final acceptance still NOT_RUN.

Only the caller-enabled fixture changed after the full regression (added barrier for exactly four concurrent thread IDs); its separate build-02 and both-architecture no-attach and real runs are final. First caller build outputs/logs retained and were never used for attach. Incremental gate checks current shared source/core against the actual regression manifest, rather than accepting changed CMake under the old N2 unchanged-source claim.

Next action: N4 checkpoint/push, then N5 fixed 9 Win32 + 10 UCRT signature/export/oracle implementation. Preserve every old result; do not rerun N2/N3A or threshold freeze merely because the task resumes.
