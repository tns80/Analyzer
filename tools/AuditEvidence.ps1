#requires -Version 7.0
param([Parameter(Mandatory)][string]$EvidenceRoot,[Parameter(Mandatory)][string]$BuildRoot)
$ErrorActionPreference='Stop'
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot);$BuildRoot=[IO.Path]::GetFullPath($BuildRoot)
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$rows=[Collections.Generic.List[object]]::new()
foreach($file in Get-ChildItem -LiteralPath $EvidenceRoot -Recurse -File){
 if($file.Extension -notin @('.json','.stdout')){continue}
 try{$r=Get-Content -LiteralPath $file.FullName -Raw -Encoding utf8|ConvertFrom-Json}catch{continue}
 if($r.schemaVersion -ne 1){continue}
 if($r.application.sha256 -and (Test-Path -LiteralPath $r.application.path -PathType Leaf)){
  $independent=(Get-FileHash -LiteralPath $r.application.path -Algorithm SHA256).Hash.ToLowerInvariant()
  $ok=$independent -ceq $r.application.sha256
  $rows.Add([pscustomobject]@{Report=$file.FullName;Fixture=$r.application.path;IndependentSha256=$independent;AnalyzerSha256=$r.application.sha256;Status=if($ok){'PASS'}else{'FAIL'}})
 }
}
if($rows.Count -eq 0){throw 'No independent hash comparisons executed'}
$rows|Export-Csv (Join-Path $EvidenceRoot 'independent-hashes.csv') -NoTypeInformation -Encoding utf8
if($rows.Status -contains 'FAIL'){throw 'Independent hash mismatch'}
$vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
$dumpbin=Join-Path $vs 'VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/dumpbin.exe'
$exe=Join-Path $BuildRoot 'analyzer/Release/analyzer.exe'
& $dumpbin /imports $exe|Set-Content (Join-Path $EvidenceRoot 'product-imports.txt') -Encoding utf8
if($LASTEXITCODE){throw 'dumpbin imports failed'}
& $dumpbin /dependents $exe|Set-Content (Join-Path $EvidenceRoot 'product-dependencies.txt') -Encoding utf8
if($LASTEXITCODE){throw 'dumpbin dependents failed'}
$forbidden='\b(CreateProcess\w*|ShellExecute\w*|WinExec|LoadLibrary\w*|GetProcAddress|OpenProcess|ReadProcessMemory|WriteProcessMemory|CreateRemoteThread\w*|DebugActiveProcess|CreateToolhelp32Snapshot|EnumProcesses|EnumProcessModules\w*|StartTrace\w*|EnableTrace\w*|SetTimeZoneInformation|SetDynamicTimeZoneInformation|SetEnvironmentVariable\w*|RegSetValue\w*|SetNamedSecurityInfo\w*|InternetOpen\w*|WinHttpOpen\w*|connect|WSAStartup)\s*\('
$matches=@(Get-ChildItem (Join-Path $project 'src') -File|Select-String -Pattern $forbidden)
$matches|Out-String|Set-Content (Join-Path $EvidenceRoot 'source-api-search.txt') -Encoding utf8
if($matches.Count){throw 'Unexpected forbidden API invocation requires review'}
$dependent=Get-Content (Join-Path $EvidenceRoot 'product-dependencies.txt') -Raw
if($dependent -match '(?i)frida|detours|tracer|winhttp|wininet|ws2_32|dbghelp'){throw 'Unexpected product dependency'}
$manifest=foreach($file in Get-ChildItem (Join-Path $project 'src'),(Join-Path $project 'tests') -Recurse -File){[pscustomobject]@{Path=[IO.Path]::GetRelativePath($project,$file.FullName);Sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}}
$manifest+=foreach($name in @('CMakeLists.txt','dependencies.lock.json','toolchain.lock.json','tools/BuildAndTest.ps1','tools/SetupCMake.ps1','tools/AuditEvidence.ps1')){$p=Join-Path $project $name;[pscustomobject]@{Path=$name;Sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}}
$manifest|Export-Csv (Join-Path $EvidenceRoot 'source-manifest.csv') -NoTypeInformation -Encoding utf8
$sampleDir=Join-Path $EvidenceRoot 'samples';[IO.Directory]::CreateDirectory($sampleDir)|Out-Null
Copy-Item -LiteralPath (Join-Path $EvidenceRoot 'cli/TEST-CLI-005.stdout') -Destination (Join-Path $sampleDir 'complete.json')
Copy-Item -LiteralPath (Join-Path $EvidenceRoot 'cli/TEST-CLI-009.stdout') -Destination (Join-Path $sampleDir 'partial.json')
Copy-Item -LiteralPath (Join-Path $EvidenceRoot 'cli/TEST-CLI-004.stdout') -Destination (Join-Path $sampleDir 'failed.json')
Copy-Item -LiteralPath (Join-Path $EvidenceRoot 'cli/TEST-CLI-001.stdout') -Destination (Join-Path $sampleDir 'summary.txt')
Get-CimInstance Win32_Processor|Select-Object Name,NumberOfCores,NumberOfLogicalProcessors|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'cpu.json') -Encoding utf8
Get-CimInstance Win32_ComputerSystem|Select-Object TotalPhysicalMemory|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'ram.json') -Encoding utf8
[IO.DriveInfo]::GetDrives()|Select-Object Name,DriveType|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'drive-types.json') -Encoding utf8
[pscustomobject]@{IndependentHashComparisons=$rows.Count;HashStatus='PASS';ForbiddenProductCallsFound=$matches.Count;BinaryDependencyReview='PASS';Note='Scope conclusion also requires manual source review; no runtime tracing used'}|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'audit-results.json') -Encoding utf8
Get-Content (Join-Path $EvidenceRoot 'audit-results.json')