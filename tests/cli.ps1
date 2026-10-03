param([string]$Analyzer,[string]$Native,[string]$Canary,[string]$EvidenceDir)
$ErrorActionPreference='Stop'
$Analyzer=[IO.Path]::GetFullPath($Analyzer);$Native=[IO.Path]::GetFullPath($Native);$Canary=[IO.Path]::GetFullPath($Canary)
$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir);[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$testRoot=Join-Path $EvidenceDir ('cli-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($testRoot)|Out-Null
$inputPath=Join-Path $testRoot 'app.exe';[IO.File]::Copy($Native,$inputPath)
$results=[Collections.Generic.List[object]]::new()
function Run([string]$id,[string[]]$arguments,[int]$expectedExit,[scriptblock]$check){
 $out=Join-Path $EvidenceDir "$id.stdout";$err=Join-Path $EvidenceDir "$id.stderr"
 $quoted=@($arguments|ForEach-Object {'"'+$_+'"'})
 $p=Start-Process -FilePath $Analyzer -ArgumentList $quoted -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
 if(-not $p.WaitForExit(30000)){$p.Kill();throw "$id timed out"}
 $p.WaitForExit();$actualExit=$p.ExitCode
 $stdout=[IO.File]::ReadAllText($out,[Text.Encoding]::UTF8);$stderr=[IO.File]::ReadAllText($err,[Text.Encoding]::UTF8)
 $ok=($actualExit -eq $expectedExit) -and (& $check $stdout $stderr)
 $results.Add([pscustomobject]@{TestId=$id;Status=if($ok){'PASS'}else{'FAIL'};ExpectedExit=$expectedExit;ActualExit=$actualExit;Evidence=$out})
}
Run 'TEST-CLI-001' @('analyze',$inputPath) 0 {param($o,$e) $o.Contains('heuristic score') -and $o.Contains('STATIC_ONLY') -and $o.Contains('not observed')}
Run 'TEST-CLI-002' @('analyze',$inputPath,'--json') 0 {param($o,$e) $r=$o|ConvertFrom-Json; $r.schemaVersion -eq 1 -and -not $o.StartsWith([char]0xfeff) -and $e.Length -eq 0}
$report=Join-Path $testRoot 'report.json'
Run 'TEST-CLI-003' @('analyze',$inputPath,'--json','--output',$report) 0 {param($o,$e) $o -ceq [IO.File]::ReadAllText($report,[Text.Encoding]::UTF8)}
Run 'TEST-CLI-004' @('analyze',(Join-Path $testRoot 'absent.exe'),'--json') 3 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'failed'}
Run 'TEST-CLI-005' @('analyze',$inputPath,'--json') 0 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'complete'}
Run 'TEST-CLI-006' @('analyze',$inputPath,'--json','--verbose') 0 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'complete' -and $e.Length -gt 0}
$oldHash=(Get-FileHash -LiteralPath $report).Hash
Run 'TEST-CLI-007-existing' @('analyze',$inputPath,'--output',$report) 6 {param($o,$e) $o.Length -eq 0 -and (Get-FileHash -LiteralPath $report).Hash -ceq $oldHash}
Run 'TEST-CLI-008-input' @('analyze',$inputPath,'--output',$inputPath) 6 {param($o,$e) $o.Length -eq 0}
Run 'TEST-CLI-008-signature' @('analyze',$inputPath,'--output',(Join-Path $testRoot 'icudtl.dat')) 6 {param($o,$e) -not (Test-Path -LiteralPath (Join-Path $testRoot 'icudtl.dat'))}
Run 'TEST-CLI-011-combination' @('analyze',$inputPath,'--json','--output',$report) 6 {param($o,$e) $o.Length -eq 0}
$fatalOutput=Join-Path $testRoot 'fatal.json'
Run 'TEST-CLI-011-fatal' @('analyze',(Join-Path $testRoot 'absent.exe'),'--json','--output',$fatalOutput) 3 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'failed' -and -not (Test-Path -LiteralPath $fatalOutput)}
Run 'TEST-CLI-010-bad' @('analyze',$inputPath,'--launch') 2 {param($o,$e) $o.Length -eq 0}
Run 'TEST-CLI-010-help' @('--help') 0 {param($o,$e) $o.Contains('Static-only')}
Run 'TEST-CLI-010-version' @('--version') 0 {param($o,$e) $o.Contains('0.3.0')}
$ownDir=Join-Path $testRoot 'canary';[IO.Directory]::CreateDirectory($ownDir)|Out-Null
$ownCanary=Join-Path $ownDir 'canary.exe';[IO.File]::Copy($Canary,$ownCanary);$marker=Join-Path $ownDir 'canary.marker'
# Explicitly permitted self-test of project-owned canary only.
$p=Start-Process -FilePath $ownCanary -WindowStyle Hidden -PassThru
if(-not $p.WaitForExit(30000)){$p.Kill();throw 'Canary self-test timeout'}
$p.WaitForExit();if($p.ExitCode -ne 0 -or [IO.File]::ReadAllText($marker) -ne 'CONTROLLED_CANARY_EXECUTED'){throw 'Canary self-test failed'}
Remove-Item -LiteralPath $marker
Run 'TEST-SCOPE-001' @('analyze',$ownCanary,'--json') 0 {param($o,$e) -not (Test-Path -LiteralPath $marker)}
[IO.File]::WriteAllText((Join-Path $ownDir 'rules.json'),'{"execute":"create marker","electron":true}')
[IO.File]::WriteAllText((Join-Path $ownDir 'decoy.ps1'),'throw "MUST NOT EXECUTE"')
[IO.File]::WriteAllText((Join-Path $ownDir 'decoy.dll'),'not executable')
Run 'TEST-SCOPE-006' @('analyze',$ownCanary,'--json') 0 {param($o,$e) -not (Test-Path -LiteralPath $marker) -and ($o|ConvertFrom-Json).framework.type -eq 'unknown'}
$identity=whoami /groups|Out-String
$identity|Set-Content (Join-Path $EvidenceDir 'standard-user-token.txt')
if(-not $identity.Contains('S-1-16-8192')){throw 'Medium Integrity token not confirmed'}
Run 'TEST-SCOPE-004' @('analyze',$inputPath,'--json') 0 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'complete'}
$denyDir=Join-Path $testRoot 'no-output';[IO.Directory]::CreateDirectory($denyDir)|Out-Null
$who=[Security.Principal.WindowsIdentity]::GetCurrent().Name;$acl=Get-Acl -LiteralPath $denyDir;$changed=Get-Acl -LiteralPath $denyDir
$changed.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,'CreateFiles','Deny'))
try{Set-Acl -LiteralPath $denyDir -AclObject $changed;Run 'TEST-CLI-007-permission' @('analyze',$inputPath,'--json','--output',(Join-Path $denyDir 'report.json')) 6 {param($o,$e) $o.Length -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $denyDir 'report.json'))}}finally{Set-Acl -LiteralPath $denyDir -AclObject $acl}
Run 'TEST-CLI-008-alias' @('analyze',$inputPath,'--output',(Join-Path $testRoot '.\APP.EXE')) 6 {param($o,$e) $o.Length -eq 0}
$partialRoot=Join-Path $testRoot 'partial';[IO.Directory]::CreateDirectory($partialRoot)|Out-Null
Copy-Item -LiteralPath $Native -Destination (Join-Path $partialRoot 'app.exe')
New-Item -ItemType Junction -Path (Join-Path $partialRoot 'resources') -Target $ownDir|Out-Null
Run 'TEST-CLI-009' @('analyze',(Join-Path $partialRoot 'app.exe'),'--json') 0 {param($o,$e) ($o|ConvertFrom-Json).analysis.status -eq 'partial'}
$results|Export-Csv (Join-Path $EvidenceDir 'cli-results.csv') -NoTypeInformation -Encoding utf8
$results|Format-Table TestId,Status,ExpectedExit,ActualExit
if($results.Status -contains 'FAIL'){exit 1}

