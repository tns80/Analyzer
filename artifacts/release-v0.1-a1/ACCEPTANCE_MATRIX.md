# V0.1 R2+A1 逐项验收矩阵

85 个 Test ID 均 PASS；映射盘环境子场景按用户批准标为 NOT_APPLICABLE，不计为实机通过。具体变更见 [R2+A1](../../V0.1_CHANGE_A1.md)。
每项夹具/hash、平台、方法、预期、实际、证据见 [详细 CSV](acceptance-matrix.csv)。

| Test ID | 状态 | 实际结果 |
|---|---|---|
| TEST-BUILD-001 | PASS | x64 Analyzer and x86/x64 fixtures built from new directory; dependencies verified |
| TEST-BUILD-002 | PASS | All 6 available test groups executed automatically; mapped-drive environment subcase excluded by user-approved R2+A1 when unavailable |
| TEST-FILE-001 | PASS | Missing path returns 3 and failed envelope |
| TEST-FILE-002 | PASS | Directory returns 3 with INPUT_TYPE |
| TEST-FILE-003 | PASS | 0/1/10/100-byte text returns 4 and NON_PE |
| TEST-FILE-004 | PASS | 432 truncations and malformed required fields return 4 without crash |
| TEST-META-001 | PASS | Three hashes equal for each x86/x64 controlled input |
| TEST-META-002 | PASS | PowerShell SHA256 equals Analyzer SHA256 for saved reports and archived constructed bytes |
| TEST-META-003 | PASS | 9.8.7.6 / Analyzer controlled fixture / Local tests; language 040904b0 and windows_version_api |
| TEST-META-004 | PASS | Null version strings; versionMetadata not_applicable; complete |
| TEST-ARCH-001 | PASS | Compiled x64 mapped x64; runtime unknown |
| TEST-ARCH-002 | PASS | Compiled x86 mapped x86; runtime unknown |
| TEST-ARCH-003 | PASS | AA64/A641/A64E/7777 mapped arm64/arm64ec/arm64x/unknown; original Machine retained |
| TEST-IMPORT-001 | PASS | kernel32.dll GetLocalTime preserved; win32Api possible with fact IDs |
| TEST-IMPORT-002 | PASS | No timezone imports yields unknown; dynamic-resolution limitation retained |
| TEST-IMPORT-003 | PASS | Mixed DLL casing deduplicated; GetLocalTime/getlocaltime remain distinct sorted symbols |
| TEST-IMPORT-004 | PASS | Delay directory true/not_supported; normal modules empty; win32Api unknown |
| TEST-DIR-001 | PASS | Parent/deep decoys ignored; 1000 unrelated files leave exactly 38 fixed probes |
| TEST-DIR-002 | PASS | Chromium filename-only score 0.35; top unknown; metadata facts retained |
| TEST-DIR-003 | PASS | Qt6Core+qwindows without import gives Q02+Q03=0.30 and top unknown |
| TEST-DIR-004 | PASS | Same-stem sidecar pair with hostpolicy gives dotnet 0.70; unrelated stem excluded |
| TEST-DIR-005 | PASS | runtime/bin exact Java branch gives 0.60 |
| TEST-FRAMEWORK-001 | PASS | Electron 0.85; Chromium parent does not create mixed |
| TEST-FRAMEWORK-002 | PASS | Qt import+core+qwindows gives 0.85 |
| TEST-FRAMEWORK-003 | PASS | Validated CLR rule gives dotnet 0.95; runtime unknown |
| TEST-FRAMEWORK-004 | PASS | jvm import+root jvm/java yields Java 0.85 |
| TEST-FRAMEWORK-005 | PASS | No clues gives unknown with top score 0 |
| TEST-FRAMEWORK-006 | PASS | Single icudtl/QtCore/jvm remains top unknown with weak candidate |
| TEST-EVIDENCE-001 | PASS | All result and breakdown references resolve to unique static evidence IDs |
| TEST-EVIDENCE-002 | PASS | Same input and metadata generate equal fact arrays and scores |
| TEST-EVIDENCE-003 | PASS | Finite scores in range; candidates <=0.95 |
| TEST-REPORT-001 | PASS | Required nested fields and types checked for complete/partial/failed; JSON roundtrip |
| TEST-REPORT-002 | PASS | schemaVersion 1; schemaRevision 2; Analyzer 0.1.0; ruleset 0.1-r2 |
| TEST-REPORT-003 | PASS | Capabilities exactly true/false/false/false |
| TEST-REPORT-004 | PASS | Process model and runtime architecture unknown; adapters empty |
| TEST-REPORT-005 | PASS | Three reports identical after removing startedAt and durationMs |
| TEST-CLI-001 | PASS | Readable common-report summary includes score, stages, facts and limitations |
| TEST-CLI-002 | PASS | Single parseable UTF-8 JSON without BOM or stderr logs |
| TEST-CLI-003 | PASS | New JSON file equals same-call JSON stdout |
| TEST-CLI-004 | PASS | Missing target returns 3 and failed JSON |
| TEST-CLI-005 | PASS | Valid target complete with exit 0 and unknown framework |
| TEST-SCOPE-001 | PASS | Controlled canary self-test writes marker; analyze does not recreate marker |
| TEST-SCOPE-002 | PASS | No target launch/load/attach/process-memory/injection/tracing API calls |
| TEST-SCOPE-003 | PASS | No prohibited dependency, helper, tracer, Adapter or DiE integrated |
| TEST-SCOPE-004 | PASS | Actual Medium Integrity run succeeds; Administrators deny-only, no elevation |
| TEST-PERF-001 | PASS | 100 MiB; 3 fresh processes, first/warm measurements; peak private commit <=128 MiB; fixed probes |
| TEST-FILE-005 | PASS | Read-denied owned fixture returns 3; nativeError 5; ACL restored by test |
| TEST-FILE-006 | PASS | Chinese/spaces/é retained in normalized path and UTF-8 JSON; console branch uses WriteConsoleW |
| TEST-FILE-007 | PASS | Local path >260 characters succeeds without truncation |
| TEST-FILE-008 | PASS | Controlled share conflict returns 3 and failed envelope |
| TEST-FILE-009 | PASS | Device/ADS/UNC/reparse and controlled Offline-attribute rejection tested; unavailable mapped-drive subcase NOT_APPLICABLE under user-approved R2+A1; no real cloud-provider claim |
| TEST-FILE-010 | PASS | DLL characteristic and 1 GiB+1 file return 4 |
| TEST-PE-001 | PASS | Truncation, overflow, section and declared directory extent failures bounded and diagnosed |
| TEST-PE-002 | PASS | Correct thunk widths; virtual-only/overflow/overlapping ranges rejected |
| TEST-PE-003 | PASS | Damaged CLR is invalid/partial and never yields N01 |
| TEST-IMPORT-005 | PASS | PE32/PE32+ ordinal=17 and name=null |
| TEST-IMPORT-006 | PASS | OFT=0 valid fallback works; invalid bound address returns 4 with explicit code |
| TEST-IMPORT-007 | PASS | Generic RegQueryValueExW evidence retained; registry unknown |
| TEST-IMPORT-008 | PASS | 1025 DLL/32769 symbols/4097-byte string/>8 MiB processed strings produce bounded partial LIMIT_EXCEEDED |
| TEST-META-005 | PASS | Multilanguage deterministic selection; missing ProductName null; fixed version fallback 1.2.3.4 |
| TEST-META-006 | PASS | Malformed resource and test-only >2 MiB API buffer size lead to null/partial diagnostics |
| TEST-ARCH-004 | PASS | PE32 CLR IL-only retains x86 file/unknown runtime; no-CLR apphost-style layout supports dotnet candidate |
| TEST-DIR-006 | PASS | Owned junction is skipped; no traversal; directory partial |
| TEST-DIR-007 | PASS | Denied signature error; test-only 130 planned probes stop at128 with 2 not_run; partial |
| TEST-DIR-008 | PASS | All zero-byte or directory signatures contribute no candidates |
| TEST-DIR-009 | PASS | Other stem contributes nothing; selected stem pair matches N03 |
| TEST-FRAMEWORK-007 | PASS | Dotnet+Chromium mixed=.90; Qt+Chromium mixed=.70; minimum component rule |
| TEST-FRAMEWORK-008 | PASS | CEF without packaging yields Chromium, no Electron candidate |
| TEST-FRAMEWORK-009 | PASS | Multiple pak/snapshot and Qt5/Qt6 remain capped; duplicate imports collapsed |
| TEST-FRAMEWORK-010 | PASS | Same-stem two sidecars+hostpolicy without CLR/import yields dotnet .70 |
| TEST-FRAMEWORK-011 | PASS | Directory-only Java runtime triad .60, medium |
| TEST-EVIDENCE-004 | PASS | Relocated root with preserved bytes/name/metadata keeps evidence equal |
| TEST-EVIDENCE-005 | PASS | Companion metadata change alters evidence while main hash unchanged |
| TEST-REPORT-006 | PASS | Fatal core failures reset inference; recoverable stages partial; delay not_supported separately |
| TEST-REPORT-007 | PASS | Only unknown/possible; possible references facts; registry unknown; adapters empty |
| TEST-REPORT-008 | PASS | Tabs, quotes and backslashes preserved in JSON and escaped in summary |
| TEST-CLI-006 | PASS | Verbose details only stderr; stdout remains JSON |
| TEST-CLI-007 | PASS | Existing output unchanged; ACL denial exit6; test-only partial-write fault leaves no report/temp |
| TEST-CLI-008 | PASS | Input/signature/case-dot alias outputs refused; no mutation |
| TEST-CLI-009 | PASS | Partial directory input exit0 with partial and diagnostics |
| TEST-CLI-010 | PASS | Bad option exit2; help/version exit0; no analysis triggered |
| TEST-CLI-011 | PASS | Failed combined output has no successful stdout; fatal analyze does not commit file |
| TEST-SCOPE-005 | PASS | Input read-only; no active network/timezone/ACL/target write path; only explicit new-report export writes |
| TEST-SCOPE-006 | PASS | Decoy scripts/DLL/rules not executed or treated as configuration |
| TEST-PERF-002 | PASS | All declared budgets exercised; 100 repeated analyses retain stable handles and exact C++ live allocation count |
