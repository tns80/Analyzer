# N9 Ready strong-exception mandatory STOP

Initial exact failure source was checkpointed/pushed as157cd156b85d6bb7d6547525d7e38c827132ab24; local/tracking/remote equality and clean state were verified before modifications. Original build08/focused01/source hashes matched. No original evidence was altered.

The binding test was an invalid TEST_SEAM sequence: a real window followed by initial HOOK_INSTALL_FAILED. It has been split into no-window install failure and valid coverage followed by incomplete stop; validator and sealed shared transition remain unchanged. These corrected cases are NOT_RUN on the new binary.

Original build08 Ready-only diagnostic reproduced AV. Equivalent-core symbol diagnostic captured allocation ordinal0: staging map allocation failure -> catch/discard -> Plan{} sentinel allocation in noexcept discard -> doctest terminate handler allocates fatal-message string -> repeated allocation/terminate recursion -> AV. Actual allocator call addresses were resolved using exact PDB and installed pinned VS DIA. No new dependency was installed. Diagnostic binary is not acceptance. Original UNKNOWN historical field remains unchanged.

Candidate now uses nullable Plan ownership/reset, separate sentinel accounting and stronger Ready proof. Build09 PASS is compilation only. First Ready-only strong-exception run FAILED: own PID28992 exited0xC0000005; XML is incomplete after opening the Ready case, stderr empty, Observer self report complete. This NEW AV has no captured failpoint/stage/causal stack; root UNKNOWN. It must not be attributed to the older allocating Plan{} defect. No proof of complete strong-exception/nonallocating receipt behavior has passed.

Wiring03/full admission-focused02/boundary02/regression03/affected shared regression/audit/COMPLETE gate/target attach NOT_RUN. N7/N8 sealed; N9 NOT_COMPLETE; N10+ NOT_STARTED. Stop here under mandatory focused failure; preserve dirty candidate and evidence.

Next recovery: exact build09 Ready causal diagnosis, then bounded repair and allocation/ownership proof. No validator relaxation, budget change, fake window/ACK, shared sealed-semantic change or native/worker modification.
