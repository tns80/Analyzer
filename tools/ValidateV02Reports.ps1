param([Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop';$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot);$rows=[Collections.Generic.List[object]]::new()
function Require([bool]$ok,[string]$message){if(-not $ok){throw $message}}
foreach($f in Get-ChildItem $EvidenceRoot -Recurse -File){
 if($f.Extension -notin @('.json','.stdout')){continue}
 try{$r=Get-Content $f.FullName -Raw|ConvertFrom-Json -AsHashtable -DateKind String}catch{continue}
 if($r.schemaVersion -ne 1 -or $r.schemaRevision -ne 3){continue}
 Require ($r.analyzerVersion -eq '0.2.0' -and $r.rulesetVersion -eq '0.1-r2') 'Version mismatch'
 Require ($r.capabilities.staticAnalysis -and $r.capabilities.runtimeAnalysis -and -not $r.capabilities.apiTrace -and -not $r.capabilities.registryTrace) 'Capabilities mismatch'
 Require ($r.application.Contains('architecture') -and $r.application.Contains('runtimeArchitecture')) 'Architecture keys missing'
 $rt=$r.runtimeObservation;Require ($rt.status -in @('not_run','complete','partial','failed')) 'Observation status invalid'
 $ids=@{};foreach($e in $r.evidence){Require (-not $ids.ContainsKey($e.id)) 'Duplicate evidence ID';$ids[$e.id]=$e;Require ($e.source -in @('static','runtime')) 'Invalid source'}
 $runtime=@($r.evidence|Where-Object source -eq 'runtime')
 Require ($runtime.Count -eq $rt.events.Count) 'Runtime evidence/event mismatch'
 Require ($runtime.Count -eq $rt.processes.Count+$rt.modules.Count) 'Fact counts mismatch'
 $processes=@{};foreach($p in $rt.processes){$key="$($p.cycle)/$($p.id)";Require (-not $processes.ContainsKey($key)) 'Duplicate process cycle';$processes[$key]=$p;Require ($p.creationTimeTicks -is [string] -and $p.id -eq "p:$($p.pid):$($p.creationTimeTicks)") 'Invalid process identity';Require ($ids.ContainsKey($p.evidenceId) -and $ids[$p.evidenceId].kind -eq 'process_presence') 'Process evidence missing'}
 foreach($p in $rt.processes){if($p.parentId){$parent=$processes["$($p.cycle)/$($p.parentId)"];Require ($null -ne $parent -and $parent.pid -eq $p.parentPid -and [uint64]$parent.creationTimeTicks -le [uint64]$p.creationTimeTicks) 'Parent identity invalid'}}
 foreach($m in $rt.modules){Require ($processes.ContainsKey("$($m.cycle)/$($m.processId)")) 'Module without process';Require ($m.architecture -eq 'unknown' -and $m.architectureReason -eq 'MODULE_ARCHITECTURE_NOT_VERIFIED' -and $m.baseAddress -is [string]) 'Module architecture overstated';Require ($ids.ContainsKey($m.evidenceId) -and $ids[$m.evidenceId].kind -eq 'module_presence') 'Module evidence missing'}
 $eventIds=@{};foreach($event in $rt.events){Require ($event.type -in @('process_observed','module_observed')) 'False event type';Require (-not $eventIds.ContainsKey($event.id)) 'Duplicate runtime event';$eventIds[$event.id]=$true;$e=$ids[$event.evidenceId];Require ($null -ne $e -and $e.source -eq 'runtime' -and $e.subject.pid -eq $event.pid -and $e.subject.processId -eq $event.processId -and $e.observation.cycle -eq $event.cycle -and $e.observation.sessionId -eq $rt.sessionId -and $event.sessionId -eq $rt.sessionId -and $e.meaning -eq 'snapshot_presence_only') 'Event lineage invalid'}
 foreach($c in $rt.comparisons){Require ($ids.ContainsKey($c.staticEvidenceId) -and $ids[$c.staticEvidenceId].source -eq 'static') 'Comparison static reference invalid';Require ($c.status -in @('observed_module','not_observed','unknown') -and $c.matchKind -in @('exact_path','name_only')) 'Comparison semantics invalid';foreach($id in $c.runtimeEvidenceIds){Require ($ids.ContainsKey($id) -and $ids[$id].kind -eq 'module_presence') 'Comparison runtime reference invalid'};if($c.status -eq 'observed_module'){Require ($c.runtimeEvidenceIds.Count -gt 0) 'Observed comparison lacks evidence'}}
 if($r.analysis.mode -eq 'static'){Require ($rt.status -eq 'not_run' -and $runtime.Count -eq 0 -and $r.application.runtimeArchitecture -eq 'unknown') 'Static-only fabricated runtime'}
 if($r.staticBaseline){$base=$r.staticBaseline;Require ($base.schemaRevision -eq 2) 'Old baseline metadata rewritten';Require ((@($r.evidence|Where-Object source -eq 'static')|ConvertTo-Json -Depth 100 -Compress) -ceq ($base.evidence|ConvertTo-Json -Depth 100 -Compress)) 'Preserved evidence changed';foreach($key in @('framework','staticAnalysis','timezoneSources','timezoneSourceEvidence')){Require (($r[$key]|ConvertTo-Json -Depth 100 -Compress) -ceq ($base[$key]|ConvertTo-Json -Depth 100 -Compress)) "Preserved field changed: $key"}}
 foreach($tz in $r.timezoneSources.Values){Require ($tz -in @('unknown','possible')) 'Unsupported timezone claim'}
 $rows.Add([pscustomobject]@{Report=$f.FullName;Mode=$r.analysis.mode;Status='PASS';Evidence=$r.evidence.Count;RuntimeEvidence=$runtime.Count;Events=$rt.events.Count;ProcessRecords=$rt.processes.Count;ModuleRecords=$rt.modules.Count})
}
Require ($rows.Count -ge 15) 'Insufficient actual report corpus'
$rows|Export-Csv (Join-Path $EvidenceRoot 'report-contract-results.csv') -NoTypeInformation
Write-Host "Report contracts: $($rows.Count) PASS"
