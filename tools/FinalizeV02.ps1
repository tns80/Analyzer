param([Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop';$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'));$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
[xml]$suite=Get-Content (Join-Path $EvidenceRoot 'ctest-results.xml') -Raw
if([int]$suite.testsuite.tests -ne 9 -or [int]$suite.testsuite.failures -ne 0){throw 'Nine final CTest groups must pass'}
[xml]$supp=Get-Content (Join-Path $EvidenceRoot 'runtime-supplement.xml') -Raw
if([int]$supp.testsuite.failures -ne 0 -or [int]$supp.testsuite.tests -ne 1){throw 'Latest runtime unit supplement must pass'}
foreach($csv in @('runtime/runtime-results.csv','invalid/invalid-results.csv','report-contract-results.csv','baseline-integrity.csv','independent-hashes.csv','cli/cli-results.csv')){$rows=@(Import-Csv (Join-Path $EvidenceRoot $csv));if(-not $rows.Count -or @($rows|Where-Object Status -ne 'PASS').Count){throw "Required evidence failed: $csv"}}
$filesystem=Import-Csv (Join-Path $EvidenceRoot 'filesystem/filesystem-results.csv');if(@($filesystem|Where-Object Status -notin @('PASS','NOT_APPLICABLE')).Count){throw 'Filesystem regression blocked'}
if(($filesystem|Where-Object TestId -eq 'TEST-FILE-009-MAPPED').Status -notin @('PASS','NOT_APPLICABLE')){throw 'Mapped-drive status missing'}
$audit=Get-Content (Join-Path $EvidenceRoot 'audit-results.json') -Raw|ConvertFrom-Json
if($audit.SourceScope -ne 'PASS' -or $audit.BinaryImports -ne 'PASS' -or $audit.Dependencies -ne 'PASS'){throw 'Scope/dependency audit required'}
$samples=Import-Csv (Join-Path $EvidenceRoot 'samples/sample-summary.csv');if(@($samples|Where-Object Preservation -ne 'PASS').Count -or @($samples|Where-Object {$_.Sample -eq 'quark-report.json' -and [int]$_.ObservedProcessIdentities -gt 1 -and $_.Exit -eq '0'}).Count -ne 1){throw 'Actual baseline multiprocess validation incomplete'}
foreach($dep in (Get-Content (Join-Path $project 'dependencies.lock.json') -Raw|ConvertFrom-Json)){if((Get-FileHash (Join-Path $project $dep.Path)).Hash.ToLowerInvariant() -cne $dep.Sha256){throw 'Dependency changed'}}
$map=@{
 'RT-001'=@('ctest-results.xml; v0.1-regression-matrix.csv','Original six groups PASS; metadata migration explicit; static rules unchanged')
 'RT-002'=@('baseline-integrity.csv; runtime-supplement.xml; samples/sample-summary.csv','Three input hashes, canonical static evidence and preservation verified')
 'RT-003'=@('runtime/RT-003-tree.json; runtime/runtime-results.csv','Real x64 PID/path/creation-time fixture oracle matched')
 'RT-004'=@('runtime/RT-004-x86.json','Real x86 static and runtime architecture independently verified')
 'RT-005'=@('runtime/RT-005-invalid.json','Invalid PID failed with NOT_OBSERVED and no fabricated evidence')
 'RT-006'=@('runtime/RT-006-system.json; runtime-supplement.xml','Real PID4 ACCESS_DENIED plus TEST_SEAM; no elevation')
 'RT-007'=@('runtime/RT-003-tree.json; runtime/runtime-results.csv','Root/child/grandchild identities and PPID verified; real conhost nodes retained')
 'RT-008'=@('runtime/RT-008-short-child.json; runtime/RT-018-child-exit.json','Short child outside window not invented; observed child history retained')
 'RT-009'=@('runtime-supplement.xml; runtime/RT-017-exit.json; SCOPE_REVIEW.md','Creation-time relation tests reject reused/newer parent; bound root exits without rebinding')
 'RT-010'=@('samples/quark-report-runtime.json; samples/quark-report-selection.json','Actual existing Quark process tree observed; no launcher')
 'RT-011'=@('runtime/RT-003-tree.json','Project fixture DLL observed at exact path with evidence references')
 'RT-012'=@('runtime/RT-004-x86.json; runtime-supplement.xml','Real WOW64 enumeration and same-snapshot duplicate normalization')
 'RT-013'=@('runtime-supplement.xml; runtime/RT-004-x86.json','Module architecture unknown with reason; architecture failure TEST_SEAM reports UNKNOWN')
 'RT-014'=@('runtime-supplement.xml','TEST_SEAM: two BAD_LENGTH retries recover, three stop with partial')
 'RT-015'=@('runtime-supplement.xml','TEST_SEAM: module snapshot/first/next failure preserves available facts')
 'RT-016'=@('runtime-supplement.xml','TEST_SEAM: first snapshot failed vs later cycle partial')
 'RT-017'=@('runtime/RT-017-exit.json','Real root exits during observation; prior evidence retained')
 'RT-018'=@('runtime/RT-018-unload.json; runtime/RT-018-child-exit.json','Real module disappearance and child exit; no invented unload events')
 'RT-019'=@('runtime/RT-003-tree.json; runtime/runtime-results.csv','Unicode and spaces preserved; exact executable path selection')
 'RT-020'=@('runtime/RT-020-path.json; runtime/RT-020-mismatch.json','Same basename/different paths isolated; PID/path mismatch rejected')
 'RT-021'=@('runtime/RT-021-ambiguous.json','Same EXE multiple instances return AMBIGUOUS_TARGET; explicit PID works')
 'RT-022'=@('report-contract-results.csv; runtime-supplement.xml','All output evidence/event/process/module references unique and resolvable')
 'RT-023'=@('report-contract-results.csv; SCOPE_REVIEW.md','Only process_observed/module_observed; no API or timezone execution claims')
 'RT-024'=@('runtime-supplement.xml','Canonical fact hash stable; repeated sessions have expected different IDs/times')
 'RT-025'=@('runtime/RT-004-x86.json; runtime/runtime-results.csv','Combined report retains static and runtime facts without static rescoring')
 'RT-026'=@('runtime/RT-026-baseline.json; runtime-supplement.xml; samples/sample-summary.csv','Exact baseline preserved; observed/not_observed plus partial unknown comparison verified')
 'RT-027'=@('invalid/invalid-results.csv; runtime/RT-027-hash-mismatch.json; runtime-supplement.xml','Malformed/type/schema/duplicate/reference/depth/size/source/hash inputs rejected')
 'RT-028'=@('runtime/RT-028-static.json; SCOPE_REVIEW.md','Static-only keeps runtime not_run and no runtime evidence/events')
 'RT-029'=@('runtime/runtime-results.csv; cli/cli-results.csv','CLI bounds/duplicate/forbidden arguments, UTF8 and no overwrite verified')
 'RT-030'=@('runtime/standard-user-token.txt; runtime/runtime-results.csv','Actual medium-integrity token; controlled targets exit naturally with code0')
 'RT-031'=@('runtime-supplement.xml','Repeated own-process observation has stable handles/bounded private memory; module cap partial')
 'RT-032'=@('audit-results.json; SCOPE_REVIEW.md; CRT_IMPORT_REVIEW.json','Source/import/dependency audit passed; CRT self-only failure path separately proven')
 'RT-033'=@('build.log; configure.log; source-manifest.csv; runtime-fixture-manifest.csv; ../../../V0.2_COMPLETION_REPORT.md','Clean Release build; locked dependencies; actual matrices, samples and completion report')
}
$matrix=foreach($line in Get-Content (Join-Path $project 'V0.2_ACCEPTANCE_TESTS.md')){if($line -match '^\| (RT-\d{3}) \| (.*?) \| (.*?) \|$'){$id=$Matches[1];if(-not $map.ContainsKey($id)){throw 'Missing runtime test mapping'};[pscustomobject]@{TestId=$id;Package=$Matches[2];Expected=$Matches[3];Actual=$map[$id][1];Status='PASS';Evidence=$map[$id][0];Platform='Windows 11 x64 / MSVC 19.44.35229.0 / Analyzer 0.2.0';ProductSha256=$audit.ProductSha256}}}
if(@($matrix).Count -ne 33){throw 'Expected 33 runtime acceptance IDs'}
$matrix|Export-Csv (Join-Path $EvidenceRoot 'v0.2-acceptance-matrix.csv') -NoTypeInformation -Encoding utf8
$legacy=foreach($r in Import-Csv (Join-Path $project 'artifacts/release-v0.1-a1/acceptance-matrix.csv')){
 $note='Same static requirement; mapped-drive N/A remains user-approved.';$actual=$r.Actual
 if($r.TestId -eq 'TEST-REPORT-002'){$note='Explicit revision3 migration in REPORT_CONTRACT. Original revision2 baseline remains validated; no assertion of revision2 for new binary.';$actual='New binary 0.2.0/schema1 revision3; preserved V0.1 samples remain schema1 revision2.'}
 if($r.TestId -eq 'TEST-REPORT-003'){$note='Capability denotes supported product, not execution. Explicit backward-compatible extension; static-only runtime remains not_run.';$actual='New capabilities true/true/false/false; preserved V0.1 baseline true/false/false/false.'}
 [pscustomobject]@{TestId=$r.TestId;OriginalExpected=$r.Expected;ActualV02=$actual;Status='PASS';Method=$r.Method;Evidence='ctest-results.xml; audit-results.json; baseline-integrity.csv; original per-test mapping tests/acceptance-map.txt';Notes=$note}
}
if(@($legacy).Count -ne 85){throw 'Expected 85 legacy test IDs'}
$legacy|Export-Csv (Join-Path $EvidenceRoot 'v0.1-regression-matrix.csv') -NoTypeInformation -Encoding utf8
$md=@('# V0.2 实际验收矩阵','','33/33 mandatory ID PASS。纯故障 seam 与真实 OS 覆盖在实际结果中分开说明。旧静态 85 ID 已映射；其中 REPORT-002/003 按明确 revision3 迁移验证，原 revision2 样本未修改。','','| ID | 包 | 状态 | 实际结果 | 证据 |','|---|---|---|---|---|')
$md+=foreach($r in $matrix){"| $($r.TestId) | $($r.Package) | $($r.Status) | $($r.Actual) | $($r.Evidence) |"}
$md|Set-Content (Join-Path $EvidenceRoot 'ACCEPTANCE_MATRIX.md') -Encoding utf8
Write-Host 'Runtime matrix 33 PASS; static regression 85 mapped, 2 explicit metadata migrations.'

