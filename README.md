# Analyzer

English | [简体中文](README.zh-CN.md)

A Windows x64/x86 timezone evidence analyzer combining static PE inspection (normal + delay-load imports), read-only runtime process/module observation, controlled Detours behavioral interception, whitelisted timezone registry tracing, and evidence-backed adapter recommendations.

**Version:** `v1.0.0` (Schema v1 Revision 9) · **Platform:** Windows x64 host (x64 & WoW64 x86 targets) · **Runtime backend:** Microsoft Detours 4.0.1

## What Analyzer 1.0.0 does

- **Static inspection (`analyze`):** PE headers, normal & delay-load imports (RVA and VA), CLR header, version resources, and companion-file metadata.
- **Runtime observation (`observe`):** Read-only Toolhelp process-tree and module snapshots, static/runtime correlation, and baseline reuse (`rev2` / `rev7` / `rev8` / `rev9` static reports).
- **Controlled behavioral observation (`run`):** Launch x64 or WoW64 x86 executables under Job Object supervision with:
  - 10-API Win32 timezone profile (`v10-win32-tz-4`) + optional `--extended-runtime-apis` (`RtlQueryTimeZoneInformation`, `_tzset`, `_localtime64_s`).
  - `--capture-from-startup` (atomic gate open on `DllMain` READY) and `--interactive` (graceful `Ctrl+C` / `CTRL_BREAK` stop).
  - Offline caller-module attribution (`callerModule` linked to verified `r:<sha256>` module evidence, zero raw pointers leaked).
  - `--trace-registry` (strictly whitelisted HKLM timezone registry subtrees, zero non-whitelisted logging, zero value-data reading).
  - `--propagate-children` (bounded same-bitness child-process propagation up to 16 processes under Job Object cleanup).
- **Evidence-backed recommendations & multi-format export:** Deterministic `processModel` and `recommendedAdapters` (every entry backed by verified evidence IDs), exportable as `json`, `summary`, `markdown`, or standalone offline `html` (`--format`).
- **Report comparison (`diff`) & offline validation (`trace_report_validate`):** Compare two reports across static, behavioral, registry, and recommendation deltas; validate Revision 4–9 reports offline.

| Capability | V0.4 | V1.0 |
|---|---|---|
| Static PE + normal imports | YES | YES |
| Static delay-load import parsing | NO | YES |
| Runtime process/module observation | YES | YES |
| 10-API Win32 TZ + optional CRT/NT probes | 4 APIs | 10 + 3 opt-in |
| Startup-phase capture (`--capture-from-startup`) | NO | YES |
| Caller module attribution (`callerModule`) | NO | YES |
| Interactive window (`--interactive`) & Job Object cleanup | NO | YES |
| Whitelisted timezone registry tracing (`--trace-registry`) | NO | YES |
| Bounded child-process propagation (`--propagate-children`) | NO | YES |
| WoW64 x86 behavioral instrumentation | NO | YES |
| Evidence-backed `processModel` & `recommendedAdapters` | NO | YES |
| Markdown / offline HTML export & `analyzer diff` | NO | YES |
| Offline validator backward compatibility | rev4–6 | rev4–9 |
| Existing-PID behavioral attach / ARM64 / elevation bypass | NO | NO |

## Quick start (CLI)

```powershell
# Static analysis (JSON / Markdown / standalone HTML)
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --json --output report-static.json
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --format html --output report-static.html

# Full controlled behavioral observation (startup + registry + child propagation + extended CRT)
.\analyzer.exe run --exe C:\path\to\app.exe --end-target --capture-from-startup --trace-registry --propagate-children --extended-runtime-apis --duration-ms 5000 --json --output report-run.json

# Compare two reports
.\analyzer.exe diff report-before.json report-after.json --format markdown

# Offline contract validation (supports rev4 through rev9)
.\trace_report_validate.exe report-run.json
```

## Fresh-clone build & verification

Requires Windows x64, Visual Studio 2022 (MSVC x64 & x86 tools), CMake >= 3.24, and Python 3. Detours 4.0.1 is compiled directly from vendored source (`third_party/detours/src/`).

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\DevBuildAndTest.ps1
```

This verifies pinned dependency SHA-256 hashes, builds x64/x86 fixtures, the sealed WoW64 x86 instrumentation sidecar, and Analyzer x64, executes all 14 CTest suites, and runs the full live V1.0 end-to-end acceptance matrix.

## Scope & non-goals

- Supports ordinary, non-protected x64 and WoW64 x86 executables under the current user.
- Does not perform privilege escalation, PPL/anti-cheat/DRM bypass, existing-PID injection, kernel hooking, or any modification to system timezone, registry, or environment variables.
- Zero events in a window prove only `not_observed_in_window` for that bounded session, never that an application has no unexercised timezone code paths.
