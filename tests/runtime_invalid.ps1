param([Parameter(Mandatory)][string]$Analyzer,[Parameter(Mandatory)][string]$EvidenceDir)
$ErrorActionPreference='Stop';$Analyzer=[IO.Path]::GetFullPath($Analyzer);$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'));$EvidenceDir=[IO.Path]::GetFullPath($EvidenceDir);[IO.Directory]::CreateDirectory($EvidenceDir)|Out-Null
$base=Get-Content (Join-Path $project 'samples/v0.1-baseline/winrar-report.json') -Raw|ConvertFrom-Json -AsHashtable -DateKind String
$cases=[ordered]@{syntax='{';schema=($base|ConvertTo-Json -Depth 100 -Compress).Replace('"schemaRevision":2','"schemaRevision":99');depth=('['*70+'0'+']'*70)}
$duplicate=Get-Content (Join-Path $project 'samples/v0.1-baseline/winrar-report.json') -Raw|ConvertFrom-Json -AsHashtable -DateKind String;$duplicate.evidence+=,$duplicate.evidence[0];$cases.duplicate=$duplicate|ConvertTo-Json -Depth 100 -Compress
$badRef=Get-Content (Join-Path $project 'samples/v0.1-baseline/winrar-report.json') -Raw|ConvertFrom-Json -AsHashtable -DateKind String;$badRef.framework.evidenceIds=@('s:missing');$cases.reference=$badRef|ConvertTo-Json -Depth 100 -Compress
$rows=foreach($name in $cases.Keys){$path=Join-Path $EvidenceDir "$name-input.json";[IO.File]::WriteAllText($path,$cases[$name]);$text=(& $Analyzer observe --baseline $path --json 2> (Join-Path $EvidenceDir "$name.stderr")) -join "`n";$exit=$LASTEXITCODE;[IO.File]::WriteAllText((Join-Path $EvidenceDir "$name-result.json"),$text);$r=$text|ConvertFrom-Json -AsHashtable;$ok=$exit -eq 3 -and $r.diagnostics.code -contains 'BASELINE_INVALID' -and $r.runtimeObservation.events.Count -eq 0;[pscustomobject]@{Test="RT-027-$name";Status=if($ok){'PASS'}else{'FAIL'};ActualExit=$exit}}
$large=Join-Path $EvidenceDir 'oversize-input.json';$stream=[IO.File]::Open($large,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write);try{$stream.SetLength(33MB)}finally{$stream.Dispose()}
$text=(& $Analyzer observe --baseline $large --json 2> (Join-Path $EvidenceDir 'oversize.stderr')) -join "`n";$exit=$LASTEXITCODE;[IO.File]::WriteAllText((Join-Path $EvidenceDir 'oversize-result.json'),$text);$r=$text|ConvertFrom-Json -AsHashtable
$rows+=[pscustomobject]@{Test='RT-027-oversize';Status=if($exit -eq 3 -and $r.diagnostics.code -contains 'BASELINE_INVALID'){'PASS'}else{'FAIL'};ActualExit=$exit}
$rows|Export-Csv (Join-Path $EvidenceDir 'invalid-results.csv') -NoTypeInformation
$rows|Format-Table
if($rows.Status -contains 'FAIL'){throw 'Baseline input rejection failed'}
