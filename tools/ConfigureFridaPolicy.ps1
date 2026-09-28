#requires -Version 7.0
param([Parameter(Mandatory)][string]$Source,[Parameter(Mandatory)][string]$BuildDir,[Parameter(Mandatory)][string]$EvidenceDir,[switch]$CompileOnly,[ValidateSet('all','core-devkit')][string]$BuildTarget='all')
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$Source=[IO.Path]::GetFullPath($Source);$BuildDir=[IO.Path]::GetFullPath($BuildDir)
$pins=Get-Content (Join-Path $project 'third_party/frida-policy/build-toolchain.json') -Raw|ConvertFrom-Json
$policy=Get-Content (Join-Path $project 'third_party/frida-policy/policy-patch.json') -Raw|ConvertFrom-Json
if((git -C $Source rev-parse HEAD) -cne $policy.upstreamCommit){throw 'Source revision differs from policy lock'}
foreach($file in $policy.files){
 $actual=(Get-FileHash -LiteralPath (Join-Path $Source $file.path)).Hash.ToLowerInvariant()
 if($actual -cne $file.patchedSha256){throw "Patched input mismatch: $($file.path)"}
}
if((git -C (Join-Path $Source 'releng') rev-parse HEAD) -cne $pins.RelengCommit){throw 'Releng revision mismatch'}
$releng=Get-Content (Join-Path $project 'third_party/frida-policy/releng-patch.json') -Raw|ConvertFrom-Json
foreach($file in $releng.files){
 if((Get-FileHash -LiteralPath (Join-Path $Source ('releng/'+$file.path))).Hash.ToLowerInvariant() -cne $file.patchedSha256){throw "Releng input mismatch: $($file.path)"}
}
$env:ANALYZER_VS_DIR=$pins.VisualStudio
$env:ANALYZER_MSVC_DIR=$pins.MsvcDirectory
$env:ANALYZER_SDK_DIR=$pins.SdkDirectory
$env:ANALYZER_SDK_VERSION=$pins.SdkVersion
$env:MESON_BUILD_ROOT=$BuildDir
$env:FRIDA_DEPS=Join-Path $Source 'deps'
$env:PYTHON=$pins.Python
$env:PYTHONUTF8='1'
$env:PYTHONIOENCODING='utf-8'
$gitExe=(Get-Command git.exe -ErrorAction Stop).Source
$env:PATH=@((Split-Path $pins.Python),(Split-Path $gitExe),(Join-Path $env:SystemRoot 'System32'),$env:SystemRoot) -join ';'
$tools=@($pins.Python,$gitExe,(Join-Path $pins.MsvcDirectory 'bin/Hostx64/x64/cl.exe'),(Join-Path $pins.MsvcDirectory 'bin/Hostx64/x86/cl.exe'),(Join-Path $pins.MsvcDirectory 'bin/Hostx64/x64/link.exe'),(Join-Path $pins.SdkDirectory "bin/$($pins.SdkVersion)/x64/rc.exe"))
$tools|ForEach-Object {[pscustomobject]@{Path=$_;Sha256=(Get-FileHash -LiteralPath $_).Hash.ToLowerInvariant()}}|Export-Csv (Join-Path $EvidenceDir 'compiler-input-hashes.csv') -NoTypeInformation -Encoding utf8
if($CompileOnly){
 if(!(Test-Path (Join-Path $BuildDir 'build.ninja'))){throw 'Configure must succeed before compilation'}
 & $pins.Python -c 'import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_make import main; main()' $Source $BuildDir $BuildTarget
 exit $LASTEXITCODE
}
$options=@("--prefix=$BuildDir/install",'--host=windows-x86_64-mt','--with-frida-version=17.18.0','--enable-local-backend','--disable-simmy-backend','--disable-fruity-backend','--disable-droidy-backend','--disable-socket-backend','--disable-barebone-backend','--disable-compiler-backend','--disable-gadget','--disable-server','--disable-portal','--disable-inject','--disable-connectivity','--disable-mapper','--disable-tests','--with-assets=embedded','--with-compat=native','--with-devkits=core','--','-Dfrida-gum:v8=disabled','-Dfrida-gum:inspector=enabled','-Dfrida-gum:database=disabled','-Dfrida-gum:tests=disabled','-Dfrida-gum:graft_tool=disabled')
$options|ConvertTo-Json|Set-Content (Join-Path $EvidenceDir 'locked-configure-options.json') -Encoding utf8
& $pins.Python -c 'import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_configure import main; main()' $Source @options
exit $LASTEXITCODE
