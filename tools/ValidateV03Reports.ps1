# Offline current-product report validation; never calls Analyzer/trace/backend.
param([Parameter(Mandatory)][string[]]$Reports,[Parameter(Mandatory)][string]$NativeValidator)
$ErrorActionPreference='Stop'
$NativeValidator=[IO.Path]::GetFullPath($NativeValidator)
$schema=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../tests/data/trace_report.schema.json'))
function Require([bool]$ok,[string]$message){if(-not $ok){throw $message}}
$rows=[Collections.Generic.List[object]]::new()
foreach($file in $Reports){
 $file=[IO.Path]::GetFullPath($file);$bytes=[IO.File]::ReadAllBytes($file)
 Require ($bytes.Length -ge 2 -and -not ($bytes[0] -eq 0xef -and $bytes[1] -eq 0xbb -and $bytes[2] -eq 0xbf)) 'UTF8 report must have no BOM'
 $json=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
 $r=ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String
 if($r.schemaRevision -eq 5){
  $schema5=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../tests/data/capability_report.schema.json'))
  Require (Test-Json -Json $json -SchemaFile $schema5 -ErrorAction Stop) 'Revision5 machine schema rejection'
  $native=@(& $NativeValidator $file 2>&1);Require ($LASTEXITCODE -eq 0) ('Revision5 C++ relation/hash rejection: '+($native -join "`n"))
  $rows.Add([pscustomobject]@{Report=$file;SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant();Revision=5;Status='PASS';Level='OFFLINE_SCHEMA_CPP'})
  continue
 }
 Require ($r.schemaVersion -eq 1 -and $r.analyzerVersion -eq '0.3.0' -and $r.rulesetVersion -eq '0.1-r2') 'Current product version mismatch'
 Require ($r.capabilities.staticAnalysis -and $r.capabilities.runtimeAnalysis -and $r.capabilities.apiTrace -and -not $r.capabilities.registryTrace) 'Current capabilities mismatch'
 if($r.schemaRevision -eq 4){
  Require (Test-Json -Json $json -SchemaFile $schema -ErrorAction Stop) 'Revision4 machine schema rejection'
  $native=@(& $NativeValidator $file 2>&1);Require ($LASTEXITCODE -eq 0) ('C++ relation/hash rejection: '+($native -join "`n"))
 }elseif($r.schemaRevision -eq 3){
  Require (-not $r.Contains('trace') -and -not $r.Contains('traceFindings') -and -not $r.Contains('limitationScopes')) 'Old command serialized trace fields'
  Require ($r.analysis.mode -in @('static','static_runtime','runtime_observation')) 'Old command mode drift'
 }else{throw 'Unknown report revision; baseline input rules are separate'}
 $rt=$r.runtimeObservation;Require ($rt.status -in @('not_run','complete','partial','failed')) 'Observation status invalid'
 $ids=@{};foreach($e in $r.evidence){Require (-not $ids.ContainsKey($e.id)) 'Duplicate evidence ID';$ids[$e.id]=$e;Require ($e.source -in @('static','runtime','trace')) 'Invalid source';if($r.schemaRevision -eq 3){Require ($e.source -ne 'trace') 'Old command trace evidence'}}
 $runtime=@($r.evidence|Where-Object source -eq 'runtime')
 Require ($runtime.Count -eq $rt.events.Count -and $runtime.Count -eq $rt.processes.Count+$rt.modules.Count) 'Runtime fact/event counts mismatch'
 $processes=@{};foreach($p in $rt.processes){$key="$($p.cycle)/$($p.id)";Require (-not $processes.ContainsKey($key)) 'Duplicate process cycle';$processes[$key]=$p;Require ($p.creationTimeTicks -is [string] -and $p.id -eq "p:$($p.pid):$($p.creationTimeTicks)") 'Process identity invalid';Require ($ids.ContainsKey($p.evidenceId) -and $ids[$p.evidenceId].kind -eq 'process_presence') 'Process evidence missing'}
 foreach($p in $rt.processes){if($p.parentId){$parent=$processes["$($p.cycle)/$($p.parentId)"];Require ($null -ne $parent -and $parent.pid -eq $p.parentPid -and [uint64]$parent.creationTimeTicks -le [uint64]$p.creationTimeTicks) 'Parent identity invalid'}}
 foreach($m in $rt.modules){Require ($processes.ContainsKey("$($m.cycle)/$($m.processId)")) 'Module without process';Require ($m.architecture -eq 'unknown' -and $m.architectureReason -eq 'MODULE_ARCHITECTURE_NOT_VERIFIED' -and $m.baseAddress -is [string]) 'Module architecture overstated';Require ($ids.ContainsKey($m.evidenceId) -and $ids[$m.evidenceId].kind -eq 'module_presence') 'Module evidence missing'}
 $eventIds=@{};foreach($event in $rt.events){Require ($event.type -in @('process_observed','module_observed')) 'Runtime event type';Require (-not $eventIds.ContainsKey($event.id)) 'Duplicate runtime event';$eventIds[$event.id]=$true;$e=$ids[$event.evidenceId];Require ($null -ne $e -and $e.source -eq 'runtime' -and $e.subject.pid -eq $event.pid -and $e.subject.processId -eq $event.processId -and $e.observation.cycle -eq $event.cycle -and $e.observation.sessionId -eq $rt.sessionId -and $event.sessionId -eq $rt.sessionId -and $e.meaning -eq 'snapshot_presence_only') 'Runtime lineage invalid'}
 foreach($c in $rt.comparisons){Require ($ids.ContainsKey($c.staticEvidenceId) -and $ids[$c.staticEvidenceId].source -eq 'static') 'Comparison static reference';Require ($c.status -in @('observed_module','not_observed','unknown') -and $c.matchKind -in @('exact_path','name_only')) 'Comparison semantics';foreach($id in $c.runtimeEvidenceIds){Require ($ids.ContainsKey($id) -and $ids[$id].kind -eq 'module_presence') 'Comparison runtime reference'};if($c.status -eq 'observed_module'){Require ($c.runtimeEvidenceIds.Count -gt 0) 'Observed comparison without evidence'}}
 if($r.analysis.mode -eq 'static'){Require ($rt.status -eq 'not_run' -and $runtime.Count -eq 0 -and $r.application.runtimeArchitecture -eq 'unknown') 'Static-only fabricated runtime'}
 if($r.staticBaseline){$base=$r.staticBaseline;Require ($base.schemaRevision -eq 2) 'Baseline revision changed';Require ((@($r.evidence|Where-Object source -eq 'static')|ConvertTo-Json -Depth 100 -Compress) -ceq ($base.evidence|ConvertTo-Json -Depth 100 -Compress)) 'Baseline facts changed';foreach($key in @('framework','staticAnalysis','timezoneSources','timezoneSourceEvidence')){Require (($r[$key]|ConvertTo-Json -Depth 100 -Compress) -ceq ($base[$key]|ConvertTo-Json -Depth 100 -Compress)) "Preserved field changed: $key"}}
 foreach($tz in $r.timezoneSources.Values){Require ($tz -in @('unknown','possible')) 'Unsupported timezone claim'}
 $rows.Add([pscustomobject]@{Report=$file;SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant();Revision=$r.schemaRevision;Status='PASS';Level='OFFLINE_SCHEMA_CPP_POWERSHELL'})
}
$rows|ConvertTo-Json -Depth 10
