param([Parameter(Mandatory)][string]$Analyzer,[Parameter(Mandatory)][string]$Fixtures64,[Parameter(Mandatory)][string]$Fixtures86,[Parameter(Mandatory)][string]$EvidenceDir,[string]$BaselineAnalyzer='')
$ErrorActionPreference='Stop'
$Analyzer=[IO.Path]::GetFullPath($Analyzer);$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir)
[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$root=Join-Path $EvidenceDir ('fixtures-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($root)|Out-Null
$results=[Collections.Generic.List[object]]::new();$owned=[Collections.Generic.List[object]]::new();$sequence=0
function Check([string]$name,[bool]$ok,[string]$detail=''){$results.Add([pscustomobject]@{Test=$name;Status=if($ok){'PASS'}else{'FAIL'};Detail=$detail});if(-not $ok){Write-Host "FAIL $name $detail"}}
function Fixture([string]$name,[string]$source,[int]$duration=12000,[int]$depth=0,[int]$short=0,[int]$unload=0){
 $dir=Join-Path $root $name;[IO.Directory]::CreateDirectory($dir)|Out-Null
 $exe=Join-Path $dir 'runtime_fixture.exe';Copy-Item -LiteralPath (Join-Path $source 'runtime_fixture.exe') -Destination $exe;Copy-Item -LiteralPath (Join-Path $source 'Qt6Core.dll') -Destination $dir
 $psi=[Diagnostics.ProcessStartInfo]::new($exe);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true
 foreach($a in @('--duration',"$duration",'--depth',"$depth",'--short',"$short",'--unload',"$unload",'--log',$dir)){$psi.ArgumentList.Add($a)}
 $proc=[Diagnostics.Process]::Start($psi);$owned.Add($proc)
 $deadline=[DateTime]::UtcNow.AddSeconds(5);while(-not (Test-Path -LiteralPath (Join-Path $dir "$($proc.Id).ready"))){if($proc.HasExited -or [DateTime]::UtcNow -gt $deadline){throw "Fixture did not become ready: $name"};Start-Sleep -Milliseconds 20}
 return @{Process=$proc;Exe=$exe;Dir=$dir}
}
function Observe([string]$name,[string[]]$arguments,[int]$exit=0){
 $path=Join-Path $EvidenceDir "$name.json";$err=Join-Path $EvidenceDir "$name.stderr"
 $text=(& $Analyzer @arguments --json 2> $err) -join "`n";$actual=$LASTEXITCODE;[IO.File]::WriteAllText($path,$text)
 Check "$name-exit" ($actual -eq $exit) "expected=$exit actual=$actual"
 if($text){return ($text|ConvertFrom-Json -AsHashtable -DateKind String)};return $null
}
try{
 $tree=Fixture '树 空格 x64' $Fixtures64 18000 2
 $small=Fixture 'x86' $Fixtures86 18000
 Start-Sleep -Milliseconds 200
 $r=Observe 'RT-003-tree' @('observe','--pid',"$($tree.Process.Id)",'--cycles','2','--interval-ms','50')
 $rt=$r.runtimeObservation;$nodes=@($rt.processes | Where-Object { $_.cycle -eq 0 -and $_.name -eq 'runtime_fixture.exe' })
 Check 'RT-003-x64' ($r.application.runtimeArchitecture -eq 'x64' -and $r.application.architecture -eq 'unknown')
 Check 'RT-007-real-tree' ($nodes.Count -eq 3 -and @($nodes|Where-Object {$null -ne $_.parentId}).Count -eq 2)
 foreach($node in $nodes){$oracle=Get-Content -LiteralPath (Join-Path $tree.Dir "$($node.pid).ready");Check "RT-007-creation-$($node.pid)" ($oracle -eq "$($node.pid) $($node.creationTimeTicks)");if($node.parentId){$parent=@($nodes|Where-Object id -eq $node.parentId);Check "RT-007-parent-$($node.pid)" ($parent.Count -eq 1 -and $node.parentPid -eq $parent[0].pid)}}
 Check 'RT-011-known-dll' (@($rt.modules|Where-Object {$_.name -ieq 'Qt6Core.dll' -and $_.path -ieq (Join-Path $tree.Dir 'Qt6Core.dll')}).Count -ge 3)
 Check 'RT-019-unicode' ($nodes[0].path.Contains('树 空格'))
 $x=Observe 'RT-004-x86' @('observe','--pid',"$($small.Process.Id)",'--exe',$small.Exe,'--cycles','1')
 Check 'RT-004-real-x86' ($x.application.runtimeArchitecture -eq 'x86' -and $x.application.architecture -eq 'x86')
 Check 'RT-012-x86-module' (@($x.runtimeObservation.modules|Where-Object name -ieq 'Qt6Core.dll').Count -eq 1)
 Check 'RT-025-static-runtime' (@($x.evidence|Where-Object source -eq 'static').Count -gt 0 -and @($x.evidence|Where-Object source -eq 'runtime').Count -gt 0)
 Check 'RT-026-comparison' (@($x.runtimeObservation.comparisons|Where-Object {$_.status -eq 'observed_module' -and $_.matchKind -eq 'exact_path'}).Count -gt 0)
 $select=Observe 'RT-020-path' @('observe','--exe',$small.Exe,'--cycles','1')
 Check 'RT-020-exact-path' (@($select.runtimeObservation.processes|Where-Object { $null -eq $_.parentId })[0].pid -eq $small.Process.Id)
 $amb=Observe 'RT-021-ambiguous' @('observe','--exe',$tree.Exe,'--cycles','1') 7
 Check 'RT-021-no-name-guess' ($amb.diagnostics.code -contains 'AMBIGUOUS_TARGET')
 $mismatch=Observe 'RT-020-mismatch' @('observe','--pid',"$($small.Process.Id)",'--exe',$tree.Exe,'--cycles','1') 7
 Check 'RT-020-mismatch-rejected' ($mismatch.diagnostics.code -contains 'TARGET_IDENTITY_MISMATCH')
 $invalid=Observe 'RT-005-invalid' @('observe','--pid','4294967295','--cycles','1') 7
 Check 'RT-005-no-facts' ($invalid.evidence.Count -eq 0 -and $invalid.diagnostics.code -contains 'NOT_OBSERVED')
 $denied=Observe 'RT-006-system' @('observe','--pid','4','--cycles','1') 7
 Check 'RT-006-real-denied' ($denied.diagnostics.code -contains 'ACCESS_DENIED')
 $static=Observe 'RT-028-static' @('analyze',$small.Exe)
 Check 'RT-028-no-runtime' ($static.runtimeObservation.status -eq 'not_run' -and $static.runtimeObservation.events.Count -eq 0 -and @($static.evidence|Where-Object source -eq 'runtime').Count -eq 0)
 if($BaselineAnalyzer){
  $basePath=Join-Path $EvidenceDir 'controlled-v0.1-baseline.json'
  $old=(& $BaselineAnalyzer analyze $small.Exe --json) -join "`n";if($LASTEXITCODE -ne 0){throw 'Old static analyzer failed'};[IO.File]::WriteAllText($basePath,$old)
  $base=$old|ConvertFrom-Json -AsHashtable -DateKind String
  $merged=Observe 'RT-026-baseline' @('observe','--baseline',$basePath,'--pid',"$($small.Process.Id)",'--cycles','1')
  Check 'RT-026-exact-baseline-preserved' (($merged.staticBaseline|ConvertTo-Json -Depth 100 -Compress) -ceq ($base|ConvertTo-Json -Depth 100 -Compress))
  Check 'RT-026-static-evidence-preserved' ((@($merged.evidence|Where-Object source -eq 'static')|ConvertTo-Json -Depth 100 -Compress) -ceq ($base.evidence|ConvertTo-Json -Depth 100 -Compress))
  foreach($key in @('framework','staticAnalysis','timezoneSources','timezoneSourceEvidence','processModel','recommendedAdapters')){Check "RT-001-static-$key" (($static[$key]|ConvertTo-Json -Depth 100 -Compress) -ceq ($base[$key]|ConvertTo-Json -Depth 100 -Compress))}
  $base.application.path=$tree.Exe;$wrong=Join-Path $EvidenceDir 'wrong-baseline.json';$base|ConvertTo-Json -Depth 100|Set-Content $wrong
  $bad=Observe 'RT-027-hash-mismatch' @('observe','--baseline',$wrong,'--pid',"$($small.Process.Id)",'--cycles','1') 7
  Check 'RT-027-no-mixed-identity' ($bad.diagnostics.code -contains 'BASELINE_IDENTITY_MISMATCH' -and $bad.runtimeObservation.events.Count -eq 0)
 }
 $quick=Fixture 'short-child' $Fixtures64 3000 0 80
 Start-Sleep -Milliseconds 300
 $shortReport=Observe 'RT-008-short-child' @('observe','--pid',"$($quick.Process.Id)",'--cycles','1')
 Check 'RT-008-no-invented-child' (@($shortReport.runtimeObservation.processes|Where-Object name -eq 'runtime_fixture.exe').Count -eq 1 -and $shortReport.runtimeObservation.limitations -contains 'SHORT_LIVED_PROCESSES_MAY_BE_MISSED' -and @(Get-ChildItem $quick.Dir -Filter '*.ready').Count -eq 2)
 $exiting=Fixture 'exiting' $Fixtures64 600
 $exitReport=Observe 'RT-017-exit' @('observe','--pid',"$($exiting.Process.Id)",'--cycles','8','--interval-ms','200')
 Check 'RT-017-preserve-exited-facts' ($exitReport.runtimeObservation.status -eq 'partial' -and $exitReport.diagnostics.code -contains 'PROCESS_EXITED' -and $exitReport.runtimeObservation.processes.Count -gt 0)
 $unload=Fixture 'unload' $Fixtures64 2500 0 0 650
 $unloaded=Observe 'RT-018-unload' @('observe','--pid',"$($unload.Process.Id)",'--cycles','6','--interval-ms','200')
 $found=@($unloaded.runtimeObservation.modules|Where-Object name -ieq 'Qt6Core.dll')
 Check 'RT-018-module-history' ($found.Count -gt 0 -and @($found|Where-Object cycle -eq 5).Count -eq 0 -and @($unloaded.runtimeObservation.events|Where-Object type -eq 'module_unload').Count -eq 0)
 $groups=whoami /groups|Out-String;$groups|Set-Content (Join-Path $EvidenceDir 'standard-user-token.txt')
 Check 'RT-030-medium-integrity' ($groups.Contains('S-1-16-8192'))
 foreach($argsBad in @(@('observe','--pid','0'),@('observe','--pid','-1'),@('observe','--pid','4294967296'),@('observe','--pid','4','--cycles','0'),@('observe','--pid','4','--pid','5'),@('observe','--pid','4','--launch'),@('observe','--pid','4','--cycles','20','--interval-ms','1000'))){$script:sequence++;$null=& $Analyzer @argsBad 2> (Join-Path $EvidenceDir "bad-$sequence.stderr");Check "RT-029-bad-$sequence" ($LASTEXITCODE -eq 2)}
 $dest=Join-Path $EvidenceDir 'existing.json';[IO.File]::WriteAllText($dest,'KEEP');$null=& $Analyzer observe --pid 4294967295 --output $dest 2> (Join-Path $EvidenceDir 'overwrite.stderr');Check 'RT-029-no-overwrite' ($LASTEXITCODE -eq 6 -and [IO.File]::ReadAllText($dest) -eq 'KEEP')
}finally{
 foreach($p in $owned){if(-not $p.WaitForExit(25000)){throw 'Controlled fixture did not terminate naturally'};$p.WaitForExit();Check "RT-030-fixture-exit-$($p.Id)" ($p.ExitCode -eq 0);$p.Dispose()}
 $results|Export-Csv (Join-Path $EvidenceDir 'runtime-results.csv') -NoTypeInformation -Encoding utf8
}
$results|Format-Table -AutoSize
if($results.Status -contains 'FAIL'){exit 1}


