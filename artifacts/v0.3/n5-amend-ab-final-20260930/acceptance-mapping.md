# N5 acceptance mapping — approved A/B basis

N5 COMPLETE only under V03-S1.2 + N5-AMEND-A/B-20260930, proposal SHA256 480b63d6be0e0ce4760337acfe9405388b918b5d6f8035c3f57860391579bfa1. No unqualified original-S1.2 full lifecycle PASS.

| Requirement/case | Result | Evidence scope |
|---|---|---|
| TR-007 | PASS | A full x64-host/x86 72 cases; B x86 five sessions; actual pointer/ABI/identity/lease |
| TR-008 | PASS | Nine Win32 x64/x86 1/7; four-thread5; all 84 Win32/context real cases |
| TR-009 | PASS | Ten UCRT x64/x86 1/7/four-thread5; all60 UCRT real cases; time width separate; fixture-only _tzset |
| TR-010-A/B | PASS | Actual-ready UCRT state; 2 static/inline/UTC zero-UCRT-entry cases; real owned-DLL missing/no-window both arches |
| TR-011 | PASS | Five null/non-null APIs both architectures and all1/7/thread5; pointer-only product classification |
| TR-012 | PASS | REAL_OS exports/bindings and actual API-set mapping; PE export evidence; controlled forwarder/alias/loop/8-hop/unknown-chain TEST_SEAM |
| TR-013 | PASS | Real counts exclude Kernel32/KernelBase double observation; real nesting retained; one-listener/ambiguity controlled TEST_SEAM |
| TR-016 | PASS | All48 A profile/context 4-thread5 cases; B threads/caller pairs; eight true caller/RVA/aggregate/identity regressions |
| TR-034-N5-B | PASS | Ten real owned-DLL sessions: missing,late,ACK-delay,unmap/close,reload,next generation/newID/newregistration/windows and same-address reuse; no dangling references in observed controlled runs |
| TR-010/034-original-S1.2-UCRT | BLOCKED | System UCRT initially missing/true full lifecycle not proven. Original two lifecycle FAILs unchanged; B is not equivalent |
| TR-034-N4-negative | PASS | Existing normalized/core regression and final fixed-agent TEST_SEAM: before-registration refs, late old-gen/newID rejection, same-address replay; not fabricated REAL_OS notices |
| TR-034-N8-full-failure | NOT_RUN | Future N8 full failure matrix; this completion covers N5 only |

REAL_OS: A-matrix/full-result.json (144 cases, each own oracle/session), A-static-x64/x86, B-* (10sessions), regression-caller-* (8). TEST_SEAM: audit-caller-03/trace_*tests.log. Independent standalone fixture oracle: audit-caller-03/probe-unattached-*.jsonl. Source/PE review: incremental-source-review.md and audit-caller-03/*.txt. Reused unchanged core regression: ctest-results.xml; final hashes and gate: acceptance-close.json/pre-attach-gate.json.

Original evidence and FAIL/BLOCKED are at ../n5-20260930 and ../n5-native-feasibility-20260930. Previous amended run ../n5-amend-ab-20260930 is retained and superseded for final backend acceptance by this run after initial coverage-barrier correction. No old PASS is assigned to final hashes. No N6/N8/N9/N10/N12 completion is asserted.
