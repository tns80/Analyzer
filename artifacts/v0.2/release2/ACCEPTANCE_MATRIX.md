# V0.2 实际验收矩阵

33/33 mandatory ID PASS。纯故障 seam 与真实 OS 覆盖在实际结果中分开说明。旧静态 85 ID 已映射；其中 REPORT-002/003 按明确 revision3 迁移验证，原 revision2 样本未修改。

| ID | 包 | 状态 | 实际结果 | 证据 |
|---|---|---|---|---|
| RT-001 | N0/N9 | PASS | Original six groups PASS; metadata migration explicit; static rules unchanged | ctest-results.xml; v0.1-regression-matrix.csv |
| RT-002 | N0/N9 | PASS | Three input hashes, canonical static evidence and preservation verified | baseline-integrity.csv; runtime-supplement.xml; samples/sample-summary.csv |
| RT-003 | N2 | PASS | Real x64 PID/path/creation-time fixture oracle matched | runtime/RT-003-tree.json; runtime/runtime-results.csv |
| RT-004 | N2 | PASS | Real x86 static and runtime architecture independently verified | runtime/RT-004-x86.json |
| RT-005 | N2 | PASS | Invalid PID failed with NOT_OBSERVED and no fabricated evidence | runtime/RT-005-invalid.json |
| RT-006 | N2/N8 | PASS | Real PID4 ACCESS_DENIED plus TEST_SEAM; no elevation | runtime/RT-006-system.json; runtime-supplement.xml |
| RT-007 | N3 | PASS | Root/child/grandchild identities and PPID verified; real conhost nodes retained | runtime/RT-003-tree.json; runtime/runtime-results.csv |
| RT-008 | N3 | PASS | Short child outside window not invented; observed child history retained | runtime/RT-008-short-child.json; runtime/RT-018-child-exit.json |
| RT-009 | N3/N8 | PASS | Creation-time relation tests reject reused/newer parent; bound root exits without rebinding | runtime-supplement.xml; runtime/RT-017-exit.json; SCOPE_REVIEW.md |
| RT-010 | N3 | PASS | Actual existing Quark process tree observed; no launcher | samples/quark-report-runtime.json; samples/quark-report-selection.json |
| RT-011 | N4 | PASS | Project fixture DLL observed at exact path with evidence references | runtime/RT-003-tree.json |
| RT-012 | N4 | PASS | Real WOW64 enumeration and same-snapshot duplicate normalization | runtime/RT-004-x86.json; runtime-supplement.xml |
| RT-013 | N4 | PASS | Module architecture unknown with reason; architecture failure TEST_SEAM reports UNKNOWN | runtime-supplement.xml; runtime/RT-004-x86.json |
| RT-014 | N4/N8 | PASS | TEST_SEAM: two BAD_LENGTH retries recover, three stop with partial | runtime-supplement.xml |
| RT-015 | N8 | PASS | TEST_SEAM: module snapshot/first/next failure preserves available facts | runtime-supplement.xml |
| RT-016 | N8 | PASS | TEST_SEAM: first snapshot failed vs later cycle partial | runtime-supplement.xml |
| RT-017 | N8 | PASS | Real root exits during observation; prior evidence retained | runtime/RT-017-exit.json |
| RT-018 | N8 | PASS | Real module disappearance and child exit; no invented unload events | runtime/RT-018-unload.json; runtime/RT-018-child-exit.json |
| RT-019 | N2/N7 | PASS | Unicode and spaces preserved; exact executable path selection | runtime/RT-003-tree.json; runtime/runtime-results.csv |
| RT-020 | N7 | PASS | Same basename/different paths isolated; PID/path mismatch rejected | runtime/RT-020-path.json; runtime/RT-020-mismatch.json |
| RT-021 | N7 | PASS | Same EXE multiple instances return AMBIGUOUS_TARGET; explicit PID works | runtime/RT-021-ambiguous.json |
| RT-022 | N5 | PASS | All output evidence/event/process/module references unique and resolvable | report-contract-results.csv; runtime-supplement.xml |
| RT-023 | N5 | PASS | Only process_observed/module_observed; no API or timezone execution claims | report-contract-results.csv; SCOPE_REVIEW.md |
| RT-024 | N5/N9 | PASS | Canonical fact hash stable; repeated sessions have expected different IDs/times | runtime-supplement.xml |
| RT-025 | N6 | PASS | Combined report retains static and runtime facts without static rescoring | runtime/RT-004-x86.json; runtime/runtime-results.csv |
| RT-026 | N6 | PASS | Exact baseline preserved; observed/not_observed plus partial unknown comparison verified | runtime/RT-026-baseline.json; runtime-supplement.xml; samples/sample-summary.csv |
| RT-027 | N6 | PASS | Malformed/type/schema/duplicate/reference/depth/size/source/hash inputs rejected | invalid/invalid-results.csv; runtime/RT-027-hash-mismatch.json; runtime-supplement.xml |
| RT-028 | N7 | PASS | Static-only keeps runtime not_run and no runtime evidence/events | runtime/RT-028-static.json; SCOPE_REVIEW.md |
| RT-029 | N7 | PASS | CLI bounds/duplicate/forbidden arguments, UTF8 and no overwrite verified | runtime/runtime-results.csv; cli/cli-results.csv |
| RT-030 | N8 | PASS | Actual medium-integrity token; controlled targets exit naturally with code0 | runtime/standard-user-token.txt; runtime/runtime-results.csv |
| RT-031 | N8 | PASS | Repeated own-process observation has stable handles/bounded private memory; module cap partial | runtime-supplement.xml |
| RT-032 | N9 | PASS | Source/import/dependency audit passed; CRT self-only failure path separately proven | audit-results.json; SCOPE_REVIEW.md; CRT_IMPORT_REVIEW.json |
| RT-033 | N10 | PASS | Clean Release build; locked dependencies; actual matrices, samples and completion report | build.log; configure.log; source-manifest.csv; runtime-fixture-manifest.csv; ../../../V0.2_COMPLETION_REPORT.md |
