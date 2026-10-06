# Analyzer 0.4.0

Windows x64, current user, one non-protected root launched under observation. The fixed v04-win32-tz-1 profile observes entries to GetLocalTime, GetTimeZoneInformation, GetDynamicTimeZoneInformation and SystemTimeToTzSpecificLocalTime. Keep analyzer.exe and analyzer-m1-instrumentation.dll together in an ASCII directory. Unicode target EXE paths are supported. An installed Windows x64 Visual C++ runtime/UCRT is required; this ZIP does not install system dependencies.

```text
analyzer.exe --help
analyzer.exe analyze C:\Windows\System32\ping.exe --json
analyzer.exe run --exe C:\Windows\System32\ping.exe --end-target --duration-ms 3000 --json --output new-report.json -- -n 3 127.0.0.1
trace_report_validate.exe new-report.json
```

run requires an absolute native x64 EXE and explicit --end-target. It inherits the environment unchanged, uses the EXE directory as target cwd, and launches without a shell. Target stdin/stdout/stderr are isolated through NUL; Analyzer JSON uses stdout and diagnostics use stderr. Output never overwrites an existing file. Default duration is 1000 ms, permitted 100..10000; max-events is 1..1024. READY deadline 5 s, close/quiesce/drain 500 ms, natural grace 1 s, termination confirmation 2 s. The root exits naturally or is ended using its retained identity/handle. This version has no detach-and-keep-running mode.

Evidence means function entry observed, not API success, returned time, timezone value, timezone adoption or conversion result. Only timezone-pointer nullness is classified for SystemTimeToTzSpecificLocalTime. No pointer addresses, structures, return values, caller modules or stacks are recorded. Startup before OPEN is outside coverage. A complete lossless zero window permits only not_observed_in_window; incomplete/lossy/failed zero remains unknown. Verified positive facts survive partial sessions.

Reports use schema 1 revision 6. Baseline input remains revision 2 only; new revision6 reports are not baseline inputs. The offline validator retains revision4/5 semantics and rejects unknown revisions. Static/Observer facts remain independently useful when behavior is unavailable. Legacy trace does not launch instrumentation and reports the behavioral gap; analyze/observe do not request behavioral collection. Registry remains NOT_IMPLEMENTED/NOT_REQUESTED.

Exit codes preserve argument2, input/admission3/4/7, internal5, output6, ordinary Observer7, behavioral gap8, otherwise0. Partial behavioral results cannot override identity/internal/output errors.

Scope excludes x86, ARM64, existing-PID behavioral attach, child propagation, Registry tracing, CRT, caller stack/module, kernel instrumentation, elevation/protection bypass, PPL/anti-cheat/DRM and commercial compatibility certification. No runtime arbitrary API selection, Frida fallback, telemetry or uploading. Target applications retain their own behavior.
