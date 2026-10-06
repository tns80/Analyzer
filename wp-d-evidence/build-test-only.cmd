@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /MD /O2 /W4 /utf-8 /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN wp-d-evidence\harness-src\wp_d_fixture.cpp /Fe:wp-d-evidence\harness-bin\wp_d_fixture.exe /Fo:wp-d-evidence\harness-bin\wp_d_fixture.obj
if errorlevel 1 exit /b 1
cl /nologo /c /std:c++20 /EHsc /MD /O2 /W4 /utf-8 /Zc:__cplusplus /permissive- /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /Isrc /Ithird_party src/m1_run_cli.cpp /Fo:wp-d-evidence\harness-bin\m1_run_cli.obj
if errorlevel 1 exit /b 1
cl /nologo /std:c++20 /EHsc /MD /O2 /W4 /utf-8 /Zc:__cplusplus /permissive- /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /Isrc /Ithird_party /Ithird_party\detours\src /Ibuild\wp-c-final\m1-generated wp-d-evidence\harness-src\wp_d_source_harness.cpp /Fe:wp-d-evidence\harness-bin\wp_d_source_harness.exe /Fo:wp-d-evidence\harness-bin\wp_d_source_harness.obj /link wp-d-evidence\harness-bin\m1_run_cli.obj build\wp-c-final\Release\analyzer_core.lib build\wp-c-final\Release\analyzer_rev6_contract.lib build\detours-official\lib.X64\detours.lib bcrypt.lib version.lib psapi.lib
exit /b %errorlevel%
