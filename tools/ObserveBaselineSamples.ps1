param([Parameter(Mandatory)][string]$Analyzer,[Parameter(Mandatory)][string]$EvidenceDir)
$ErrorActionPreference='Stop';$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'));$Analyzer=[IO.Path]::GetFullPath($Analyzer);$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir);[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$summary=[Collections.Generic.List[object]]::new()
foreach($file in Get-ChildItem (Join-Path $project 'samples/v0.1-baseline') -Filter '*.json'){
 $base=Get-Content $file.FullName -Raw|ConvertFrom-Json -AsHashtable -DateKind String
 $before=(Get-FileHash $file.FullName).Hash
 $candidates=@(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $base.application.path}|Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate)
 $ids=@($candidates.ProcessId);$roots=@($candidates|Where-Object {$_.ParentProcessId -notin $ids}|Sort-Object CreationDate)
 $argsList=@('observe','--baseline',$file.FullName,'--cycles','3','--interval-ms','250','--json')
 if($roots.Count){$argsList+=@('--pid',"$($roots[0].ProcessId)")}
 $name=$file.BaseName;$candidates|ConvertTo-Json -Depth 5|Set-Content (Join-Path $EvidenceDir "$name-selection.json")
 $text=(& $Analyzer @argsList 2> (Join-Path $EvidenceDir "$name.stderr")) -join "`n";$exit=$LASTEXITCODE;[IO.File]::WriteAllText((Join-Path $EvidenceDir "$name-runtime.json"),$text)
 $r=$text|ConvertFrom-Json -AsHashtable -DateKind String
 if(($r.staticBaseline|ConvertTo-Json -Depth 100 -Compress) -cne ($base|ConvertTo-Json -Depth 100 -Compress)){throw "Baseline changed: $name"}
 if((@($r.evidence|Where-Object source -eq 'static')|ConvertTo-Json -Depth 100 -Compress) -cne ($base.evidence|ConvertTo-Json -Depth 100 -Compress)){throw "Static evidence changed: $name"}
 foreach($key in @('framework','staticAnalysis','timezoneSources','timezoneSourceEvidence')){if(($r[$key]|ConvertTo-Json -Depth 100 -Compress) -cne ($base[$key]|ConvertTo-Json -Depth 100 -Compress)){throw "Static semantic changed: $name/$key"}}
 if((Get-FileHash $file.FullName).Hash -cne $before){throw 'User sample modified'}
 $processCount=@($r.runtimeObservation.processes.id|Select-Object -Unique).Count;$moduleCount=$r.runtimeObservation.modules.Count
 if($roots.Count -and ($exit -ne 0 -or $processCount -lt 1 -or $moduleCount -lt 1)){throw "Actual running sample observation failed: $name"}
 $summary.Add([pscustomobject]@{Sample=$file.Name;BaselineSha256=$before.ToLowerInvariant();SelectedPid=if($roots.Count){$roots[0].ProcessId}else{$null};Exit=$exit;Status=$r.runtimeObservation.status;StaticStatus=$base.analysis.status;StaticArchitecture=$r.application.architecture;RuntimeArchitecture=$r.application.runtimeArchitecture;ObservedProcessIdentities=$processCount;ModuleRecords=$moduleCount;StaticEvidence=$base.evidence.Count;RuntimeEvidence=@($r.evidence|Where-Object source -eq 'runtime').Count;ObservedComparisons=@($r.runtimeObservation.comparisons|Where-Object status -eq 'observed_module').Count;NotObservedComparisons=@($r.runtimeObservation.comparisons|Where-Object status -eq 'not_observed').Count;UnknownComparisons=@($r.runtimeObservation.comparisons|Where-Object status -eq 'unknown').Count;Preservation='PASS';Diagnostics=($r.diagnostics.code -join ',')})
}
$summary|Export-Csv (Join-Path $EvidenceDir 'sample-summary.csv') -NoTypeInformation -Encoding utf8
$summary|Format-Table Sample,SelectedPid,Status,ObservedProcessIdentities,ModuleRecords,ObservedComparisons,Preservation -AutoSize
if(@($summary|Where-Object {$_.ObservedProcessIdentities -gt 1 -and $_.Sample -eq 'quark-report.json'}).Count -lt 1){throw 'Actual Chromium/Electron type multiprocess sample not verified'}
