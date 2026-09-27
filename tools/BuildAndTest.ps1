#requires -Version 7.0
param([string]$BuildRoot='', [string]$EvidenceRoot='')
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $project
$tag=Get-Date -Format 'yyyyMMdd-HHmmss'
if(-not $BuildRoot){$BuildRoot=Join-Path $project "build/acceptance-$tag"}
if(-not $EvidenceRoot){$EvidenceRoot=Join-Path $project "artifacts/acceptance-$tag"}
$BuildRoot=[IO.Path]::GetFullPath($BuildRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
if(Test-Path -LiteralPath $BuildRoot){throw 'Clean-build directory must not already exist; nothing will be deleted'}
[IO.Directory]::CreateDirectory($BuildRoot)|Out-Null
[IO.Directory]::CreateDirectory($EvidenceRoot)|Out-Null
$vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if(-not $vs){throw 'MSVC Build Tools not found'}
$cmake=Join-Path $project 'tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe'
$ctest=Join-Path (Split-Path $cmake) 'ctest.exe'
$powerShell=Join-Path $PSHOME 'pwsh.exe'
$lock=Get-Content dependencies.lock.json -Raw | ConvertFrom-Json
foreach($dep in $lock){if((Get-FileHash -LiteralPath $dep.Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $dep.Sha256){throw "Dependency hash mismatch: $($dep.Path)"}}
if(-not (Test-Path -LiteralPath $cmake)){throw 'Run tools/SetupCMake.ps1 to obtain pinned CMake 4.4.3'}
$cmakeVersion=& $cmake --version
if($LASTEXITCODE -ne 0 -or $cmakeVersion[0] -cne 'cmake version 4.4.3'){throw 'Pinned CMake 4.4.3 required'}
$cmakeVersion|Set-Content (Join-Path $EvidenceRoot 'cmake-version.txt') -Encoding utf8
function Invoke-Logged([string]$exe,[string[]]$arguments,[string]$log){
 & $exe @arguments 2>&1 | Tee-Object -FilePath (Join-Path $EvidenceRoot $log)
 if($LASTEXITCODE -ne 0){throw "Command failed ($LASTEXITCODE): $exe; log: $log"}
}
foreach($arch in @('x64','Win32')){
 $name=if($arch -eq 'x64'){'fixtures-x64'}else{'fixtures-x86'}
 $dir=Join-Path $BuildRoot $name
 Invoke-Logged $cmake @('-S','tests/fixture-project','-B',$dir,'-G','Visual Studio 17 2022','-A',$arch,'-T','version=14.44.35207','-DCMAKE_SYSTEM_VERSION=10.0.26100.0') "$name-configure.log"
 Invoke-Logged $cmake @('--build',$dir,'--config','Release') "$name-build.log"
}
$sample=Join-Path $BuildRoot 'performance-100MiB.exe'
[IO.File]::Copy((Join-Path $BuildRoot 'fixtures-x64/Release/native_no_tz.exe'),$sample)
$stream=[IO.File]::Open($sample,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$stream.SetLength(100MB)}finally{$stream.Dispose()}
$analyzerDir=Join-Path $BuildRoot 'analyzer'
Invoke-Logged $cmake @('-S','.','-B',$analyzerDir,'-G','Visual Studio 17 2022','-A','x64','-T','version=14.44.35207','-DCMAKE_SYSTEM_VERSION=10.0.26100.0','-DANALYZER_ACCEPTANCE=ON',("-DANALYZER_POWERSHELL=$powerShell"),("-DANALYZER_EVIDENCE_DIR=$EvidenceRoot"),("-DANALYZER_PERF_FIXTURE=$sample")) 'configure.log'
Invoke-Logged $cmake @('--build',$analyzerDir,'--config','Release') 'build.log'
Invoke-Logged $ctest @('--test-dir',$analyzerDir,'-C','Release','--output-on-failure','--output-junit',(Join-Path $EvidenceRoot 'ctest-results.xml')) 'ctest.log'
& (Join-Path $analyzerDir 'Release/analyzer_tests.exe') --list-test-cases | Set-Content (Join-Path $EvidenceRoot 'core-test-cases.txt') -Encoding utf8
$fixtureFiles=@(Get-ChildItem (Join-Path $analyzerDir 'test-artifacts/fixtures') -Filter '*.exe' -File)
$fixtureFiles+=@(Get-ChildItem (Join-Path $BuildRoot 'fixtures-x64/Release'),(Join-Path $BuildRoot 'fixtures-x86/Release') -Filter '*.exe' -File)
$fixtureFiles+=@(Get-Item -LiteralPath $sample)
$manifest=foreach($file in $fixtureFiles){
 $sha=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
 if($file.Directory.Name -eq 'fixtures' -and $file.BaseName -cne $sha){throw 'Independent fixture hash verification failed'}
 [pscustomobject]@{FixtureId=$file.BaseName;Path=$file.FullName;Sha256=$sha;Bytes=$file.Length;Source='tests/tests.cpp or tests/native.cpp + RC or tests/canary.cpp; see test case';Toolchain='MSVC 19.44.35229.0 / SDK 10.0.26100.0';License='Project-owned controlled fixture; no third-party binary';Expected='See test case and V0.1_ACCEPTANCE_TESTS.md; not derived from Analyzer output'}
}
$manifest|Export-Csv (Join-Path $EvidenceRoot 'fixture-manifest.csv') -NoTypeInformation -Encoding utf8
Get-FileHash -LiteralPath (Join-Path $analyzerDir 'Release/analyzer.exe') -Algorithm SHA256|Format-List|Out-File (Join-Path $EvidenceRoot 'product-sha256.txt') -Encoding utf8
& $vswhere -latest -products '*' -format json|Set-Content (Join-Path $EvidenceRoot 'visual-studio.json') -Encoding utf8
Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,BuildNumber,OSArchitecture|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'windows.json') -Encoding utf8
Get-CimInstance Win32_DiskDrive|Select-Object Model,InterfaceType,Size|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'disks.json') -Encoding utf8
$PSVersionTable|Out-String|Set-Content (Join-Path $EvidenceRoot 'powershell-version.txt') -Encoding utf8
[pscustomobject]@{BuildRoot=$BuildRoot;EvidenceRoot=$EvidenceRoot;Analyzer=(Join-Path $analyzerDir 'Release/analyzer.exe');ExecutedGroupsStatus='PASS';AcceptanceStatus=if((Import-Csv (Join-Path $EvidenceRoot 'filesystem/filesystem-results.csv')).Status -contains 'BLOCKED'){'BLOCKED'}else{'NOT_RUN'};Note='CTest groups cover available cases; full acceptance also requires per-ID matrix and scope review'}|ConvertTo-Json|Set-Content (Join-Path $EvidenceRoot 'run.json') -Encoding utf8
Get-Content (Join-Path $EvidenceRoot 'run.json')
