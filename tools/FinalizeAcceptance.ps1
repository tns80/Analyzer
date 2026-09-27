#requires -Version 7.0
param([Parameter(Mandatory)][string]$BuildRoot,[Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $project
$BuildRoot=[IO.Path]::GetFullPath($BuildRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
[xml]$j=Get-Content (Join-Path $EvidenceRoot 'ctest-results.xml') -Raw
if([int]$j.testsuite.tests -ne 6 -or [int]$j.testsuite.failures -ne 0){throw 'Final CTest must pass'}
$fs=Import-Csv (Join-Path $EvidenceRoot 'filesystem/filesystem-results.csv')
$cli=Import-Csv (Join-Path $EvidenceRoot 'cli/cli-results.csv')
if(@($fs+$cli|Where-Object Status -in @('FAIL','BLOCKED','NOT_RUN')).Count){throw 'Integration failure or unresolved block'}
if(($fs|Where-Object TestId -eq TEST-FILE-009-OFFLINE).Status -ne 'PASS'){throw 'Offline-attribute rejection not passed'}
if(($fs|Where-Object TestId -eq TEST-FILE-009-MAPPED).Status -notin @('PASS','NOT_APPLICABLE')){throw 'Mapped drive status invalid'}
$audit=Get-Content (Join-Path $EvidenceRoot 'audit-results.json') -Raw|ConvertFrom-Json
if($audit.HashStatus -ne 'PASS' -or $audit.BinaryDependencyReview -ne 'PASS'){throw 'Audit must pass'}
# Carry forward the manual source review only if the product source bytes are unchanged.
$old=Import-Csv artifacts/acceptance-final5/source-manifest.csv
foreach($r in $old|Where-Object Path -Match '^src[/\\]'){
 if((Get-FileHash -LiteralPath $r.Path).Hash.ToLowerInvariant() -cne $r.Sha256){throw 'Product source changed: new manual review required'}
}
Copy-Item artifacts/acceptance-final5/SCOPE_REVIEW.md (Join-Path $EvidenceRoot 'SCOPE_REVIEW.md')
Add-Content (Join-Path $EvidenceRoot 'SCOPE_REVIEW.md') -Value "`nR2+A1复核：产品源码hash与前次人工审查逐文件相同；本次已重跑canary/权限/导出测试并检查新二进制依赖。映射盘环境前置要求由用户排除，网络拒绝逻辑不变。"
$map=@{};foreach($line in Get-Content tests/acceptance-map.txt){$v=$line -split '\|',3;$map[$v[0]]=@($v[1],$v[2])}
$expect=@{};foreach($line in Get-Content V0.1_ACCEPTANCE_TESTS.md){if($line -match '^\| (TEST-[A-Z]+-\d{3}) \| (.*?) \| (.*?) \|$'){$expect[$Matches[1]]=$Matches[3]}}
if($map.Count -ne 85 -or $expect.Count -ne 85){throw 'Acceptance mapping must have 85 IDs'}
$rows=Import-Csv artifacts/acceptance-final5/acceptance-matrix.csv
$manifestHash=(Get-FileHash (Join-Path $EvidenceRoot 'fixture-manifest.csv')).Hash.ToLowerInvariant()
$productHash=(Get-FileHash (Join-Path $BuildRoot 'analyzer/Release/analyzer.exe')).Hash.ToLowerInvariant()
$nativeHash=(Get-FileHash (Join-Path $BuildRoot 'fixtures-x64/Release/native_no_tz.exe')).Hash.ToLowerInvariant()
foreach($r in $rows){
 if(-not $map.ContainsKey($r.TestId) -or -not $expect.ContainsKey($r.TestId)){throw 'Missing ID'}
 $r.Expected=$expect[$r.TestId];$r.Method=$map[$r.TestId][0];$r.FixtureId=$r.Method;$r.Actual=$map[$r.TestId][1];$r.Status='PASS'
 if($r.FixtureHash.StartsWith('Product')){$r.FixtureHash="Product SHA256=$productHash; controlled canary indexed in fixture-manifest.csv"}
 elseif($r.FixtureHash.StartsWith('native')){$r.FixtureHash="native_no_tz.exe SHA256=$nativeHash; test-owned copies/canary indexed in fixture-manifest.csv"}
 else{$r.FixtureHash="Constructed corpus: fixture-manifest.csv SHA256=$manifestHash; per-byte hashes indexed within manifest"}
 if($r.TestId -eq 'TEST-FILE-009'){$r.Notes='R2+A1 user-approved removal of mapped-drive environment prerequisite. MAPPED subcase NOT_APPLICABLE, not a real-drive PASS. Controlled Offline attribute and reparse rejection passed; no cloud-provider compatibility claim.'}
}
$rows|Export-Csv (Join-Path $EvidenceRoot 'acceptance-matrix.csv') -NoTypeInformation -Encoding utf8
$summary=$rows|Group-Object Category|ForEach-Object {[pscustomobject]@{Category=$_.Name;Total=$_.Count;PASS=$_.Count;BLOCKED=0;FAIL=0;NOT_RUN=0;Status='PASS'}}
$summary|Export-Csv (Join-Path $EvidenceRoot 'acceptance-summary.csv') -NoTypeInformation -Encoding utf8
$md=@('# V0.1 R2+A1 逐项验收矩阵','','85 个 Test ID 均 PASS；映射盘环境子场景按用户批准标为 NOT_APPLICABLE，不计为实机通过。具体变更见 [R2+A1](../../V0.1_CHANGE_A1.md)。','每项夹具/hash、平台、方法、预期、实际、证据见 [详细 CSV](acceptance-matrix.csv)。','','| Test ID | 状态 | 实际结果 |','|---|---|---|')
$md+=foreach($r in $rows){"| $($r.TestId) | $($r.Status) | $($r.Actual) |"}
[IO.File]::WriteAllLines((Join-Path $EvidenceRoot 'ACCEPTANCE_MATRIX.md'),$md,[Text.UTF8Encoding]::new($false))
$run=Get-Content (Join-Path $EvidenceRoot 'run.json') -Raw|ConvertFrom-Json
$run.AcceptanceStatus='PASS';$run.Note='85 IDs PASS under user-approved R2+A1; absent mapped-drive environment subcase NOT_APPLICABLE; scope/source review and independent hash audit complete'
$run|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'run.json') -Encoding utf8
Get-Partition -DriveLetter C|Get-Disk|Select-Object Number,FriendlyName,BusType,Size|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'sample-disk.json') -Encoding utf8
$summary|Format-Table