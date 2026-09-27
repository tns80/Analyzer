param([Parameter(Mandatory)][string]$BuildRoot,[Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop';$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'));$BuildRoot=[IO.Path]::GetFullPath($BuildRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe';$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dumpbin=Join-Path $vs 'VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/dumpbin.exe';$exe=Join-Path $BuildRoot 'analyzer/Release/analyzer.exe'
& $dumpbin /imports $exe|Set-Content (Join-Path $EvidenceRoot 'product-imports.txt');if($LASTEXITCODE){throw 'imports failed'}
& $dumpbin /dependents $exe|Set-Content (Join-Path $EvidenceRoot 'product-dependencies.txt');if($LASTEXITCODE){throw 'dependents failed'}
$forbidden='\b(CreateProcess\w*|ShellExecute\w*|WinExec|LoadLibrary\w*|GetProcAddress|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread\w*|DebugActiveProcess|SuspendThread|ResumeThread|TerminateProcess|StartTrace\w*|EnableTrace\w*|SetTimeZoneInformation|SetDynamicTimeZoneInformation|SetEnvironmentVariable\w*|RegSetValue\w*|SetNamedSecurityInfo\w*|AdjustTokenPrivileges|InternetOpen\w*|WinHttpOpen\w*|connect|WSAStartup)\s*\('
$bad=@(Get-ChildItem (Join-Path $project 'src') -File|Select-String -Pattern $forbidden);$bad|Out-String|Set-Content (Join-Path $EvidenceRoot 'source-forbidden-api-search.txt');if($bad.Count){throw 'Forbidden product call found'}
$binary=Get-Content (Join-Path $EvidenceRoot 'product-imports.txt') -Raw
$forbiddenImports='(?m)^\s+[0-9A-F]+\s+(CreateProcess\w*|ShellExecute\w*|ReadProcessMemory|WriteProcessMemory|CreateRemoteThread\w*|DebugActiveProcess|SuspendThread|ResumeThread|TerminateProcess|SetTimeZoneInformation|SetDynamicTimeZoneInformation|SetEnvironmentVariable\w*|RegSetValue\w*|AdjustTokenPrivileges)\s*$'
foreach($hit in [regex]::Matches($binary,$forbiddenImports)){
 if($hit.Groups[1].Value -ne 'TerminateProcess'){throw "Forbidden product import: $($hit.Groups[1].Value)"}
 # A compiler CRT import is not evidence of target termination. Require reviewed, byte-bound disassembly;
 # the source-call prohibition above remains unconditional, including TerminateProcess.
 $proofPath=Join-Path $EvidenceRoot 'CRT_IMPORT_REVIEW.json';if(-not (Test-Path $proofPath)){throw 'CRT self-termination import needs disassembly review'}
 $proof=Get-Content $proofPath -Raw|ConvertFrom-Json
 if($proof.ProductSha256 -cne (Get-FileHash $exe).Hash.ToLowerInvariant() -or $proof.Target -cne 'GetCurrentProcess()' -or $proof.CallSites -ne 1 -or $proof.DisassemblySha256 -cne (Get-FileHash (Join-Path $EvidenceRoot $proof.Disassembly)).Hash.ToLowerInvariant()){throw 'CRT import review does not match this binary'}
}
$dep=Get-Content (Join-Path $EvidenceRoot 'product-dependencies.txt') -Raw;if($dep -match '(?i)frida|detours|tracer|winhttp|wininet|ws2_32|dbghelp'){throw 'Forbidden dependency'}
# Runtime calls may only occur in the explicitly authorized observer source.
$observerCalls=@(Get-ChildItem (Join-Path $project 'src') -File|Select-String -Pattern '\b(OpenProcess|CreateToolhelp32Snapshot|Process32FirstW|Process32NextW|Module32FirstW|Module32NextW|IsWow64Process2)\s*\(')
if(@($observerCalls|Where-Object {$_.Filename -ne 'runtime.cpp'}).Count){throw 'Observer call outside observer module'}
$observerCalls|Out-String|Set-Content (Join-Path $EvidenceRoot 'observer-api-review.txt')
$source=Get-Content (Join-Path $project 'src/runtime.cpp') -Raw;if($source -match 'PROCESS_ALL_ACCESS|PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_CREATE_THREAD|PROCESS_SUSPEND_RESUME'){throw 'Excess process access rights'}
$before=Import-Csv (Join-Path $project 'artifacts/v0.2/n0/prechange-manifest.csv')
$sampleRows=foreach($r in $before|Where-Object {$_.Path -match 'samples[/\\]v0.1-baseline.*\.json$'}){$actual=(Get-FileHash (Join-Path $project $r.Path)).Hash.ToLowerInvariant();[pscustomobject]@{Path=$r.Path;Expected=$r.Sha256;Actual=$actual;Status=if($actual -eq $r.Sha256){'PASS'}else{'FAIL'}}}
$sampleRows|Export-Csv (Join-Path $EvidenceRoot 'baseline-integrity.csv') -NoTypeInformation
if(@($sampleRows).Count -ne 3 -or $sampleRows.Status -contains 'FAIL'){throw 'Baseline integrity audit failed'}
$hashes=foreach($f in Get-ChildItem $EvidenceRoot -Recurse -File -Filter '*.json'){
 if($f.Name -match 'wrong-baseline|selection|-input'){continue}
 try{$r=Get-Content $f.FullName -Raw|ConvertFrom-Json -AsHashtable -DateKind String}catch{continue}
 if($r.schemaVersion -eq 1 -and $r.application.sha256 -and (Test-Path -LiteralPath $r.application.path)){$h=(Get-FileHash -LiteralPath $r.application.path).Hash.ToLowerInvariant();[pscustomobject]@{Report=$f.FullName;Path=$r.application.path;IndependentSha256=$h;AnalyzerSha256=$r.application.sha256;Status=if($h -ceq $r.application.sha256){'PASS'}else{'FAIL'}}}
}
$hashes|Export-Csv (Join-Path $EvidenceRoot 'independent-hashes.csv') -NoTypeInformation;if(@($hashes).Count -lt 5 -or $hashes.Status -contains 'FAIL'){throw 'Independent hashes failed'}
$files=@(Get-ChildItem (Join-Path $project 'src'),(Join-Path $project 'tests') -Recurse -File)+@(Get-ChildItem (Join-Path $project 'tools') -File)+@(Get-ChildItem $project -File)
$files|ForEach-Object {[pscustomobject]@{Path=[IO.Path]::GetRelativePath($project,$_.FullName);Sha256=(Get-FileHash $_.FullName).Hash.ToLowerInvariant()}}|Export-Csv (Join-Path $EvidenceRoot 'source-manifest.csv') -NoTypeInformation
[pscustomobject]@{SourceScope='PASS';BinaryImports='PASS';Dependencies='PASS';ObserverCallsOnlyInRuntimeModule=$true;ProcessRights='QUERY_LIMITED_INFORMATION | SYNCHRONIZE';BaselineIntegrity='PASS';IndependentHashes=@($hashes).Count;ProductSha256=(Get-FileHash $exe).Hash.ToLowerInvariant();Note='Read-only scope audit; no API tracing used. Test fixture startup/load calls exist only in tests.'}|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'audit-results.json')
Get-Content (Join-Path $EvidenceRoot 'audit-results.json')

