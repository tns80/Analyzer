<#
.SYNOPSIS
Packages verified Analyzer Release binaries, docs, and Rev11 schema into a self-checked ZIP + SHA256SUMS.txt.
#>
param(
    [string]$Version = '1.1.1',
    [string]$BinDir = '',
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $BinDir) { $BinDir = Join-Path $project 'build/dev-x64/analyzer/Release' }
if (-not $OutDir) { $OutDir = Join-Path $project 'build/release' }
$BinDir = [IO.Path]::GetFullPath($BinDir)
$OutDir = [IO.Path]::GetFullPath($OutDir)

$pkgName = "Analyzer-$Version-win-x64"
$stageDir = Join-Path $OutDir $pkgName
$zipPath = Join-Path $OutDir "$pkgName.zip"
$sumsPath = Join-Path $OutDir 'SHA256SUMS.txt'

if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
[IO.Directory]::CreateDirectory($stageDir) | Out-Null
[IO.Directory]::CreateDirectory((Join-Path $stageDir 'schema')) | Out-Null

$bins = @(
    'analyzer.exe',
    'trace_report_validate.exe',
    'analyzer-m1-instrumentation.dll',
    'analyzer-m1-instrumentation-x86.dll',
    'analyzer-m1-injector-x86.exe'
)
foreach ($b in $bins) {
    $src = Join-Path $BinDir $b
    if (-not (Test-Path -LiteralPath $src)) { throw "Missing release binary: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir $b)
}

foreach ($doc in @('README.md', 'README.zh-CN.md', 'V1.1_RELEASE_REPORT.md')) {
    Copy-Item -LiteralPath (Join-Path $project $doc) -Destination (Join-Path $stageDir $doc)
}
Copy-Item -LiteralPath (Join-Path $project 'schema/report-revision11.schema.json') -Destination (Join-Path $stageDir 'schema/report-revision11.schema.json')

# Write internal SHA256SUMS.txt inside the package
$innerLines = @()
Get-ChildItem -LiteralPath $stageDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $innerLines += "$h  $rel"
}
[IO.File]::WriteAllText((Join-Path $stageDir 'SHA256SUMS.txt'), ($innerLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))

Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($sumsPath, "$zipHash  $pkgName.zip`n", [Text.UTF8Encoding]::new($false))

# Self-verify extracted archive
$verifyDir = Join-Path $OutDir 'verify-extract'
if (Test-Path -LiteralPath $verifyDir) { Remove-Item -LiteralPath $verifyDir -Recurse -Force }
Expand-Archive -LiteralPath $zipPath -DestinationPath $verifyDir -Force
$exRoot = Join-Path $verifyDir $pkgName
$exAnalyzer = Join-Path $exRoot 'analyzer.exe'
$exValidator = Join-Path $exRoot 'trace_report_validate.exe'

$verOut = (& $exAnalyzer --version) -join "`n"
if ($LASTEXITCODE -ne 0 -or $verOut -notmatch [regex]::Escape($Version) -or $verOut -notmatch 'revision 11' -or $verOut -notmatch '1\.1-r2') {
    throw "Extracted analyzer.exe --version mismatch: $verOut"
}
foreach ($doc in @('README.md', 'README.zh-CN.md')) {
    $txt = Get-Content -LiteralPath (Join-Path $exRoot $doc) -Raw -Encoding UTF8
    if ($txt -notmatch [regex]::Escape("v$Version") -or $txt -notmatch 'GetDynamicTimeZoneInformationEffectiveYears') {
        throw "Extracted $doc is stale or missing v$Version / EffectiveYears"
    }
}

$crtFixture = Join-Path $BinDir 'v10_crt_fixture.exe'
if (Test-Path -LiteralPath $crtFixture) {
    $mdOut = Join-Path $verifyDir 'check.md'
    $htmlOut = Join-Path $verifyDir 'check.html'
    $jsonOut = Join-Path $verifyDir 'check.json'
    & $exAnalyzer run --exe $crtFixture --end-target --capture-from-startup --extended-runtime-apis --duration-ms 2000 --format markdown --output $mdOut | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Extracted analyzer markdown export failed ($LASTEXITCODE)" }
    & $exAnalyzer run --exe $crtFixture --end-target --capture-from-startup --extended-runtime-apis --duration-ms 2000 --format html --output $htmlOut | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Extracted analyzer html export failed ($LASTEXITCODE)" }
    & $exAnalyzer run --exe $crtFixture --end-target --capture-from-startup --extended-runtime-apis --duration-ms 2000 --json --output $jsonOut | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Extracted analyzer json export failed ($LASTEXITCODE)" }
    & $exValidator $jsonOut | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Extracted trace_report_validate failed ($LASTEXITCODE)" }

    $mdTxt = Get-Content -LiteralPath $mdOut -Raw -Encoding UTF8
    $htmlTxt = Get-Content -LiteralPath $htmlOut -Raw -Encoding UTF8
    if ($mdTxt -notmatch 'TZ Environment Variable Present') { throw 'Extracted Markdown missing TZ Environment Variable Present' }
    if ($htmlTxt -notmatch 'TZ Env Present' -or $htmlTxt -match '<script') { throw 'Extracted HTML missing TZ Env Present or contains script' }
}

Write-Host "[OK] Packaged and verified $zipPath"
Write-Host "[OK] SHA256: $zipHash"
