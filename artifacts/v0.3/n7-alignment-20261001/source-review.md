# N7 formal acceptance alignment — current source review

Basis: unchanged V03-S1.2 + N5-AMEND-A/B-20260930; user explicitly authorized this N7 driver/oracle and finalization correction on 2026-10-01. No new amendment. Start checkpoint 0cef533684ebd68d7ccfb15cdefe56de9f858c43.

TR-028 requires independent frozen C, root-first stable prefix16, no refill, honest attempted/excluded classification, exact disjoint partition and actual-window session status. It does not require every prefix target to record or cleanup to be confirmed. TR-035/036/037 full failure/budget verification remains N8; global limits and safety remain active during N7.

Shared product changes: retain the first actual host transport error before stop; reuse SessionModel::finish(unconfirmed) when shutdown/exit cannot be confirmed; snapshot finality means lifecycle closed, not clean cleanup. Missing coverage closes remain missing; existing facts and attempt history remain. A real shutdown notice is retained pending owned worker exit verification within the existing absolute deadline. If no target is ready, stop the actual backend rather than wait for a nonexistent recording epoch.

The failed cleanup path closes only the exact host-owned kill-on-close worker Job. Targets have never joined this Job. Startup still uses suspended OWN worker, assignment/verification before resume, exactly two inherited handles. INTERNAL early and per-frame Job checks remain untouched. No extra worker, altered ACK, queue, scheduling, native initialization, permissions, or target control.

Test-only changes: accepted-attempt ledger comes from existing model accept-before-ACK hook, stop marker from actual first stop call, independent partition checker consumes independently established C/prefix and observed causes. REAL driver waits for actual recording or a saved final failure result; it never creates ready, registration, coverage, event or successful cleanup. Budget cases retain actual driver error and unconfirmed cleanup. Unexpected protocol/model errors and target safety failure still fail the cell. Default product has no new profile/script/DLL/address/runtime input.

Non-REAL verification: A–G oracle positives/negatives, shared model successful/failed/partial/unattempted/unconfirmed closure, first error retention, late ready/refill rejection; actual pinned no-target GroupEngine verifies prefix16/four slots/skip-before-attach/late ACK non-revival/owner callback and cancellation/cleanup lifetimes. These are TEST_SEAM, not REAL_OS PASS.

Initial test mistakes retained: first normalized test incorrectly expected recorded after cancellation; corrected to existing partial semantics. First blanket CTest also ran three unconfigured performance entries with empty fixture input; no performance/threshold PASS claim. Fresh affected regression excludes those out-of-scope N12 entries and writes regression-02, preserving initial logs.

Native/source/SDK/helper/agent inputs are reused only by exact hash (172 immutable native records); current default worker source/build manifest is exact-hash verified. The existing fixed second-child denial variant is rebuilt separately. New host CMake compile/link commands, compiler, source/header inputs and binary hash are recorded. Licenses/notices/native initialization are unaffected. Specifications, report contracts, schema and frozen threshold are unchanged.

Historical evidence remains unchanged: TR-028 original FAIL and recovery FAIL, preparation/native stalls, six-target INTERNAL diagnostic consumed, cleanup ACK-backpressure defect, and N5 system-UCRT legacy BLOCKED/historical FAIL. This change is not a native stall or ACK-backpressure repair. N7 is NOT COMPLETE pending fresh current-binary TR-023..028 matrix. N8 is NOT_STARTED.
