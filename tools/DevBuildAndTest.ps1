<#
.SYNOPSIS
Self-contained fresh-clone build, unit/contract CTest, and live E2E smoke script for Analyzer (Windows x64 MSVC).
#>
param(
    [string]$BuildDir = '',
    [string]$Config = 'Release',
    [ValidateSet('Auto', 'Ninja', 'VisualStudio')]
    [string]$Generator = 'Auto',
    [switch]$SkipSmoke
)

$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $project

if (-not $BuildDir) {
    $BuildDir = Join-Path $project 'build/dev-x64'
}
$BuildDir = [IO.Path]::GetFullPath($BuildDir)

# 1. Verify pinned third-party dependencies (nlohmann/json, doctest, Detours v4.0.1)
$lock = Get-Content (Join-Path $project 'dependencies.lock.json') -Raw | ConvertFrom-Json
foreach ($dep in $lock) {
    $p = Join-Path $project $dep.Path
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing vendored dependency: $($dep.Path)" }
    $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $dep.Sha256) { throw "Dependency hash mismatch: $($dep.Path)" }
}
$detoursLock = Get-Content (Join-Path $project 'third_party/detours/detours-source.lock.json') -Raw | ConvertFrom-Json
foreach ($entry in $detoursLock.vendoredFiles) {
    $p = Join-Path $project (Join-Path 'third_party/detours' $entry.path)
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing vendored Detours file: $($entry.path)" }
    $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $entry.sha256) { throw "Detours hash mismatch: $($entry.path)" }
}
Write-Host '[OK] Pinned dependency hashes verified.'

# 2. Locate Visual Studio 2022 & CMake (>= 3.24)
$vsCandidates = @(
    'C:\Program Files\Microsoft Visual Studio\2022\Enterprise',
    'C:\Program Files\Microsoft Visual Studio\2022\Professional',
    'C:\Program Files\Microsoft Visual Studio\2022\Community',
    'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
)
$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsRoot = $null
$vsFromVswhere = $false
if (Test-Path -LiteralPath $vswhere) {
    try {
        $vsRoot = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($vsRoot) { $vsFromVswhere = $true }
    } catch {}
}
if (-not $vsRoot) {
    $vsRoot = $vsCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $vsRoot) { throw 'Visual Studio 2022 with x64 MSVC tools not found.' }

$cmakeCandidates = @(
    (Join-Path $project 'tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe'),
    (Join-Path $vsRoot 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe')
)
$cmake = $cmakeCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $cmake) {
    $cmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($cmd) { $cmake = $cmd.Source }
}
if (-not $cmake) { throw 'CMake (>= 3.24) not found.' }
$ctest = Join-Path (Split-Path $cmake) 'ctest.exe'
$ninja = Join-Path $vsRoot 'Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe'
if (-not (Test-Path -LiteralPath $ninja)) {
    $ncmd = Get-Command ninja -ErrorAction SilentlyContinue
    if ($ncmd) { $ninja = $ncmd.Source } else { $ninja = $null }
}
$vcvars64 = Join-Path $vsRoot 'VC/Auxiliary/Build/vcvars64.bat'
$vcvars32 = Join-Path $vsRoot 'VC/Auxiliary/Build/vcvarsamd64_x86.bat'
if (-not (Test-Path -LiteralPath $vcvars32)) { $vcvars32 = Join-Path $vsRoot 'VC/Auxiliary/Build/vcvars32.bat' }
$useNinja = ($Generator -eq 'Ninja') -or ($Generator -eq 'Auto' -and $ninja -and (Test-Path -LiteralPath $vcvars64) -and (Test-Path -LiteralPath $vcvars32))

Write-Host "[OK] Using VS: $vsRoot"
Write-Host "[OK] Using CMake: $cmake"
Write-Host "[OK] Generator: $(if ($useNinja) { "Ninja ($ninja)" } else { 'Visual Studio 17 2022' })"

function Invoke-WithVcVars([string]$bat, [string]$cmdLine) {
    & cmd.exe /d /c "call `"$bat`" >nul && $cmdLine"
    if ($LASTEXITCODE -ne 0) { throw "Command failed ($LASTEXITCODE): $cmdLine" }
}

# 3. Build controlled x64/x86 fixtures + Analyzer
$fixtureSrc = Join-Path $project 'tests/fixture-project'
if ($useNinja) {
    if (-not $ninja -or -not (Test-Path -LiteralPath $vcvars64) -or -not (Test-Path -LiteralPath $vcvars32)) {
        throw 'Ninja generator requested but ninja.exe or vcvars64/32.bat was not found.'
    }
    $fix64Dir = Join-Path $BuildDir "fixtures-x64/$Config"
    $fix86Dir = Join-Path $BuildDir "fixtures-x86/$Config"
    $x86SidecarDir = Join-Path $BuildDir "x86-sidecar/$Config"
    $analyzerBuildDir = Join-Path $BuildDir "analyzer/$Config"
    $commonNinja = "-G Ninja `"-DCMAKE_MAKE_PROGRAM=$ninja`" -DCMAKE_BUILD_TYPE=$Config -DCMAKE_POLICY_DEFAULT_CMP0141=NEW -DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded"

    Write-Host '[STEP] Building x64 fixtures...'
    Invoke-WithVcVars $vcvars64 "`"$cmake`" -S `"$fixtureSrc`" -B `"$fix64Dir`" $commonNinja && `"$cmake`" --build `"$fix64Dir`" --parallel"
    Write-Host '[STEP] Building x86 fixtures...'
    Invoke-WithVcVars $vcvars32 "`"$cmake`" -S `"$fixtureSrc`" -B `"$fix86Dir`" $commonNinja && `"$cmake`" --build `"$fix86Dir`" --parallel"
    Write-Host '[STEP] Building x86 WoW64 instrumentation sidecar...'
    $x86SidecarSrc = Join-Path $project 'cmake/x86-instrumentation'
    Invoke-WithVcVars $vcvars32 "`"$cmake`" -S `"$x86SidecarSrc`" -B `"$x86SidecarDir`" $commonNinja && `"$cmake`" --build `"$x86SidecarDir`" --parallel"
    Write-Host '[STEP] Building Analyzer (x64)...'
    Invoke-WithVcVars $vcvars64 "`"$cmake`" -S `"$project`" -B `"$analyzerBuildDir`" $commonNinja -DBUILD_TESTING=ON -DANALYZER_M1_COMPONENT_TESTS=ON -DANALYZER_REV6_COMPONENT_TESTS=ON `"-DM1_X86_DIR=$x86SidecarDir`" && `"$cmake`" --build `"$analyzerBuildDir`" --parallel"

    $ctestDir = $analyzerBuildDir
    $binDir = $analyzerBuildDir
    $x86BinDir = $x86SidecarDir
} else {
    $vsInstanceArg = @()
    if (-not $vsFromVswhere) {
        $msbuild = Join-Path $vsRoot 'MSBuild/Current/Bin/MSBuild.exe'
        $vsVer = '17.14.0.0'
        if (Test-Path -LiteralPath $msbuild) {
            $vi = (Get-Item -LiteralPath $msbuild).VersionInfo
            $vsVer = "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
        }
        $vsNorm = $vsRoot.Replace('\', '/')
        $vsInstanceArg = @("-DCMAKE_GENERATOR_INSTANCE=$vsNorm,version=$vsVer")
    }
    foreach ($pair in @(@('x64', 'fixtures-x64'), @('Win32', 'fixtures-x86'))) {
        $arch = $pair[0]; $dir = Join-Path $BuildDir $pair[1]
        & $cmake -S $fixtureSrc -B $dir -G 'Visual Studio 17 2022' -A $arch @vsInstanceArg
        if ($LASTEXITCODE -ne 0) { throw "Fixture ($arch) configure failed ($LASTEXITCODE)" }
        & $cmake --build $dir --config $Config --parallel
        if ($LASTEXITCODE -ne 0) { throw "Fixture ($arch) build failed ($LASTEXITCODE)" }
    }
    $x86SidecarDir = Join-Path $BuildDir 'x86-sidecar'
    $x86SidecarSrc = Join-Path $project 'cmake/x86-instrumentation'
    & $cmake -S $x86SidecarSrc -B $x86SidecarDir -G 'Visual Studio 17 2022' -A Win32 @vsInstanceArg
    if ($LASTEXITCODE -ne 0) { throw "x86 sidecar configure failed ($LASTEXITCODE)" }
    & $cmake --build $x86SidecarDir --config $Config --parallel
    if ($LASTEXITCODE -ne 0) { throw "x86 sidecar build failed ($LASTEXITCODE)" }
    $x86BinDir = Join-Path $x86SidecarDir $Config
    $analyzerBuildDir = Join-Path $BuildDir 'analyzer'
    & $cmake -S $project -B $analyzerBuildDir -G 'Visual Studio 17 2022' -A x64 @vsInstanceArg `
        -DBUILD_TESTING=ON -DANALYZER_M1_COMPONENT_TESTS=ON -DANALYZER_REV6_COMPONENT_TESTS=ON "-DM1_X86_DIR=$x86BinDir"
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }
    & $cmake --build $analyzerBuildDir --config $Config --parallel
    if ($LASTEXITCODE -ne 0) { throw "CMake build failed ($LASTEXITCODE)" }

    $ctestDir = $analyzerBuildDir
    $binDir = Join-Path $analyzerBuildDir $Config
}

# 4. Run CTest suite
$ctestArgs = @('--test-dir', $ctestDir, '--output-on-failure')
if (-not $useNinja) { $ctestArgs += @('-C', $Config) }
& $ctest @ctestArgs
if ($LASTEXITCODE -ne 0) { throw "CTest failed ($LASTEXITCODE)" }
Write-Host '[OK] All CTest suites passed.'

# 5. Live E2E Smoke (analyze + run ping.exe + trace_report_validate)
if (-not $SkipSmoke) {
    $analyzer = Join-Path $binDir 'analyzer.exe'
    $validator = Join-Path $binDir 'trace_report_validate.exe'
    $smokeDir = Join-Path $BuildDir 'smoke-reports'
    if (Test-Path -LiteralPath $smokeDir) { Remove-Item -LiteralPath $smokeDir -Recurse -Force }
    [IO.Directory]::CreateDirectory($smokeDir) | Out-Null

    $analyzeJson = Join-Path $smokeDir 'analyze-ping.json'
    & $analyzer analyze 'C:\Windows\System32\ping.exe' --json --output $analyzeJson | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Smoke analyze failed ($LASTEXITCODE)" }
    & $validator $analyzeJson
    if ($LASTEXITCODE -ne 0) { throw "Validator failed on analyze-ping.json ($LASTEXITCODE)" }

    & python (Join-Path $project 'tools/RunV10Acceptance.py') $binDir $x86BinDir $smokeDir
    if ($LASTEXITCODE -ne 0) { throw "V1.0 compatibility acceptance suite failed ($LASTEXITCODE)" }
    $smokeV11Dir = Join-Path $BuildDir 'smoke-reports-v11'
    if (Test-Path -LiteralPath $smokeV11Dir) { Remove-Item -LiteralPath $smokeV11Dir -Recurse -Force }
    [IO.Directory]::CreateDirectory($smokeV11Dir) | Out-Null
    & python (Join-Path $project 'tools/RunV11Acceptance.py') $binDir $x86BinDir $smokeV11Dir
    if ($LASTEXITCODE -ne 0) { throw "V1.1 live acceptance suite failed ($LASTEXITCODE)" }
    Write-Host '[OK] Live E2E smoke + V1.0 compat + V1.1 acceptance + offline validator passed.'
}
