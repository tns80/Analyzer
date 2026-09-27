param([string]$Analyzer,[string]$Native,[string]$EvidenceDir)
$ErrorActionPreference='Stop'
$Analyzer=[IO.Path]::GetFullPath($Analyzer)
$Native=[IO.Path]::GetFullPath($Native)
$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir)
[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$testRoot=Join-Path $EvidenceDir ('fs-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($testRoot)|Out-Null
$results=[Collections.Generic.List[object]]::new()
function Run([string]$id,[string]$inputPath,[int]$expectedExit,[scriptblock]$check){
 $out=Join-Path $EvidenceDir "$id.json";$err=Join-Path $EvidenceDir "$id.stderr.txt"
 $proc=Start-Process -FilePath $Analyzer -ArgumentList @('analyze',('"'+$inputPath+'"'),'--json') -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
 if(-not $proc.WaitForExit(30000)){$proc.Kill();throw "$id timed out"}
 $proc.WaitForExit();$exitCode=$proc.ExitCode
 $r=Get-Content -LiteralPath $out -Raw -Encoding utf8 | ConvertFrom-Json
 $ok=($exitCode -eq $expectedExit) -and (& $check $r)
 $results.Add([pscustomobject]@{TestId=$id;Input=$inputPath;ExpectedExit=$expectedExit;ActualExit=$exitCode;Status=if($ok){'PASS'}else{'FAIL'};Evidence=$out})
 if(-not $ok){Write-Host "$id FAIL actual exit=$exitCode"}
}
$normal=Join-Path $testRoot '测试 空格 é.exe';Copy-Item -LiteralPath $Native -Destination $normal
Run 'TEST-FILE-006' $normal 0 {param($r) $r.application.path -ceq $normal}
$longDir=$testRoot
1..6|ForEach-Object {$longDir=Join-Path $longDir ('long-path-'+('x'*40))}
[IO.Directory]::CreateDirectory($longDir)|Out-Null
$long=Join-Path $longDir 'long.exe';[IO.File]::Copy($Native,$long)
Run 'TEST-FILE-007' $long 0 {param($r) $r.application.path.Length -gt 260}
$lock=[IO.File]::Open($normal,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try {Run 'TEST-FILE-008' $normal 3 {param($r) $r.analysis.status -eq 'failed'}} finally {$lock.Dispose()}
$blocked=Join-Path $testRoot 'blocked.exe';Copy-Item -LiteralPath $Native -Destination $blocked
$who=[Security.Principal.WindowsIdentity]::GetCurrent().Name
$acl=Get-Acl -LiteralPath $blocked
$deny=[Security.AccessControl.FileSystemAccessRule]::new($who,'ReadData','Deny')
$changed=Get-Acl -LiteralPath $blocked;$changed.AddAccessRule($deny)
try {Set-Acl -LiteralPath $blocked -AclObject $changed;Run 'TEST-FILE-005' $blocked 3 {param($r) $r.diagnostics.nativeError -contains 5}} finally {Set-Acl -LiteralPath $blocked -AclObject $acl}
Run 'TEST-FILE-009-ADS' ($normal+':stream') 3 {param($r) $r.analysis.status -eq 'failed'}
Run 'TEST-FILE-009-UNC' '\\localhost\C$\not-opened.exe' 3 {param($r) $r.analysis.status -eq 'failed'}
Run 'TEST-FILE-009-DEVICE' '\\.\NUL' 3 {param($r) $r.analysis.status -eq 'failed'}
$outside=Join-Path $testRoot 'own-link-destination';[IO.Directory]::CreateDirectory($outside)|Out-Null
[IO.File]::WriteAllText((Join-Path $outside 'app.asar'),'decoy')
$layout=Join-Path $testRoot 'linked-layout';[IO.Directory]::CreateDirectory($layout)|Out-Null
$target=Join-Path $layout 'app.exe';Copy-Item -LiteralPath $Native -Destination $target
New-Item -ItemType Junction -Path (Join-Path $layout 'resources') -Target $outside|Out-Null
Run 'TEST-DIR-006' $target 0 {param($r) ($r.staticAnalysis.directory.probes|Where-Object relativePath -eq 'resources/app.asar').state -eq 'skipped' -and $r.staticAnalysis.directory.status -eq 'partial'}
Run 'TEST-FILE-009-REPARSE' (Join-Path $layout 'resources\app.exe') 3 {param($r) $r.diagnostics.code -contains 'REPARSE_OR_PLACEHOLDER'}
$deniedDir=Join-Path $testRoot 'denied-layout';[IO.Directory]::CreateDirectory($deniedDir)|Out-Null
Copy-Item -LiteralPath $Native -Destination (Join-Path $deniedDir 'app.exe')
$companion=Join-Path $deniedDir 'icudtl.dat';[IO.File]::WriteAllText($companion,'x')
$acl=Get-Acl -LiteralPath $companion;$changed=Get-Acl -LiteralPath $companion
$changed.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,'FullControl','Deny'))
try{Set-Acl -LiteralPath $companion -AclObject $changed;Run 'TEST-DIR-007' (Join-Path $deniedDir 'app.exe') 0 {param($r) ($r.staticAnalysis.directory.probes|Where-Object relativePath -eq 'icudtl.dat').state -eq 'error' -and $r.staticAnalysis.directory.status -eq 'partial'}}finally{Set-Acl -LiteralPath $companion -AclObject $acl}
# Controlled unavailable-file attribute fixture, not a real cloud-provider integration.
$placeholder=Join-Path $testRoot 'offline-placeholder.exe'
Copy-Item -LiteralPath $Native -Destination $placeholder
$attributes=[IO.File]::GetAttributes($placeholder)
try {
 [IO.File]::SetAttributes($placeholder,($attributes -bor [IO.FileAttributes]::Offline))
 if(-not ([IO.File]::GetAttributes($placeholder) -band [IO.FileAttributes]::Offline)){throw 'Offline fixture attribute was not applied'}
 Run 'TEST-FILE-009-OFFLINE' $placeholder 3 {param($r) $r.diagnostics.code -contains 'REPARSE_OR_PLACEHOLDER' -and $null -eq $r.application.sha256}
} finally {[IO.File]::SetAttributes($placeholder,$attributes)}
$network=@([IO.DriveInfo]::GetDrives()|Where-Object DriveType -eq 'Network')
if($network.Count){
 Run 'TEST-FILE-009-MAPPED' ($network[0].Name+'Analyzer-rejection-probe.exe') 3 {param($r) $r.diagnostics.code -contains 'PATH_REJECTED'}
}else{
 $results.Add([pscustomobject]@{TestId='TEST-FILE-009-MAPPED';Input='No existing mapped network drive';ExpectedExit=3;ActualExit=$null;Status='NOT_APPLICABLE';Evidence='R2+A1: user excluded the requirement for an existing mapped drive; product still rejects network paths'})
}
$results|Export-Csv (Join-Path $EvidenceDir 'filesystem-results.csv') -NoTypeInformation -Encoding utf8
$results|Format-Table TestId,Status,ExpectedExit,ActualExit
if($results.Status -contains 'FAIL'){exit 1}
