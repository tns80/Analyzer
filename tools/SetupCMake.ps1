#requires -Version 7.0
# Build-time tool download only. Analyzer never invokes this script.
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$version='4.4.3'
$expected='4d52ebab7193a698651639ed80d8d04fd903358843572cf44c7fd234cb7c26ab'
$directory=Join-Path $PSScriptRoot 'toolchain'
$exe=Join-Path $directory "cmake-$version-windows-x86_64/bin/cmake.exe"
if(Test-Path -LiteralPath $exe){& $exe --version;if($LASTEXITCODE){throw 'Existing CMake failed'};return}
$cache=Join-Path $project 'artifacts/install-cache'
[IO.Directory]::CreateDirectory($cache)|Out-Null
$archive=Join-Path $cache "cmake-$version-windows-x86_64.zip"
if(-not (Test-Path -LiteralPath $archive)){
 Invoke-WebRequest "https://github.com/Kitware/CMake/releases/download/v$version/cmake-$version-windows-x86_64.zip" -OutFile $archive
}
if((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected){throw 'CMake archive SHA256 mismatch'}
[IO.Directory]::CreateDirectory($directory)|Out-Null
Expand-Archive -LiteralPath $archive -DestinationPath $directory
& $exe --version
if($LASTEXITCODE){throw 'CMake setup failed'}