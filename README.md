# Analyzer

English | [简体中文](README.zh-CN.md)

A Windows x64/x86 timezone evidence analyzer combining static PE inspection (normal + delay-load imports), read-only runtime process/module observation, controlled Detours behavioral interception, whitelisted timezone registry tracing, and evidence-backed adapter recommendations.

**Version:** `v1.1.1` (Schema v1 Revision 11 · Ruleset `1.1-r2`) · **Platform:** Windows x64 host (x64 & WoW64 x86 targets) · **Runtime backend:** Microsoft Detours 4.0.1

## What Analyzer 1.1.1 does

- **Static inspection (`analyze`):** PE headers, normal & delay-load imports (RVA and VA, including Windows system `icu.dll`), CLR header, version resources, and companion-file metadata.
- **Runtime observation (`observe`):** Read-only Toolhelp process-tree and module snapshots, static/runtime correlation, and baseline reuse (`rev2` / `rev7` / `rev8` / `rev9` / `rev10` / `rev11` static reports).
- **Controlled behavioral observation (`run`):** Launch x64 or WoW64 x86 executables under Job Object supervision with:
  - 12-API Win32 timezone profile (`v11-win32-tz-6`, adding Win8+ `EnumDynamicTimeZoneInformation` and `GetDynamicTimeZoneInformationEffectiveYears`, with per-session `attachedCoreApis` coverage tracking so unhooked APIs report `unknown` rather than `not_observed_in_window`) + 9 opt-in `--extended-runtime-apis` (`RtlQueryTimeZoneInformation` and 8 UCRT timezone functions: `_tzset`, `_localtime64_s`, `_localtime64`, `_localtime32_s`, `_mktime64`, `_get_timezone`, `_get_daylight`, `_get_dstbias`) + boolean-only `tzEnvPresent` sensing (never records the `TZ` value).
  - `--capture-from-startup` (atomic gate open on `DllMain` READY) and `--interactive` (graceful `Ctrl+C` / `CTRL_BREAK` stop).
  - Dynamic loader awareness (`LdrRegisterDllNotification`): records transient/ephemeral DLL spans (`moduleLoads` / `t:<sha256>`) alongside Toolhelp snapshots (`r:<sha256>`) so unloaded DLLs still resolve `callerModule` (zero raw pointers leaked), and dynamically late-hooks `ucrtbase.dll` / `msvcrt.dll` / `advapi32.dll` for `/MT` hosts.
  - `--trace-registry` (strictly whitelisted HKLM timezone registry subtrees with zero non-whitelisted logging and zero value-data reading): stack-only `ntdll!NtQueryKey` canonical path fallback (stepwise opens and `ControlSetNNN` expansion), 512-slot LRU handle lineage table, and native `NtOpenKey` / `NtOpenKeyEx` / `NtQueryValueKey` probes.
  - `--propagate-children` (bounded same-bitness child-process propagation up to 64 processes under Job Object active-process wait for detached launchers, CIG `MicrosoftSignedOnly` / `StoreSignedOnly` fail-open with granular `skipReasons`), plus opt-in `--propagate-cross-arch` (`x64 -> x86` relay via the sealed WoW64 x86 sidecar).
- **Evidence-backed recommendations & multi-format export:** Deterministic `processModel` and `recommendedAdapters` (`1.1-r2`, isolating CRT-only events from `win32_tz_api_hook`, including Windows system `icu.dll` -> `icu_tz_override` and `tzEnvPresent` caveats; every entry backed by verified evidence IDs), exportable as `json`, `summary`, `markdown`, or standalone offline `html` (`--format`).
- **Report comparison (`diff`) & offline validation (`trace_report_validate`):** Compare two reports across static, behavioral, registry, and recommendation deltas (`hasStaticChanges` / `hasBehavioralChanges` / `hasRecommendationChanges`, including cross-revision `rev9 -> rev11`); validate Revision 4–11 reports offline.

| Capability | V0.4 | V1.0 | V1.1 |
|---|---|---|---|
| Static PE + normal imports | YES | YES | YES |
| Static delay-load imports & system `icu.dll` rules | NO | Delay-load | Delay-load + `icu.dll` |
| Runtime process/module observation | YES | YES | YES (rev2/7/8/9/10/11 reuse) |
| Win32 TZ API + optional CRT/NT probes | 4 APIs | 10 + 3 opt-in | 12 (`attachedCoreApis`) + 9 opt-in + `tzEnvPresent` |
| Startup-phase capture (`--capture-from-startup`) | NO | YES | YES |
| Caller module attribution (`callerModule`) | NO | Toolhelp (`r:`) | Toolhelp (`r:`) + LDR ephemeral (`t:`) |
| Late-loaded CRT dynamic hooking (`/MT` hosts) | NO | NO | YES (`LdrRegisterDllNotification`) |
| Interactive window (`--interactive`) & Job Object wait | NO | Root exit | Active-process Job wait |
| Whitelisted timezone registry tracing (`--trace-registry`) | NO | Win32 `Reg*` (64 FIFO) | Win32 + `NtQueryKey` + Native `Nt*` (512 LRU) |
| Child-process propagation (`--propagate-children`) | NO | 16 same-arch | 64 + CIG fail-open + opt-in `--propagate-cross-arch` |
| WoW64 x86 behavioral instrumentation | NO | YES | YES |
| Evidence-backed `processModel` & `recommendedAdapters` | NO | `1.0-r1` | `1.1-r2` |
| Markdown / offline HTML export & `analyzer diff` | NO | YES | YES (incl. `skipReasons`, `tzEnvPresent`, `moduleLoads`) |
| Offline validator backward compatibility | rev4–6 | rev4–9 | rev4–11 |
| Existing-PID attach / CIG bypass / kernel driver (`KUSER_SHARED_DATA`) | NO | NO | NO |

## Quick start (CLI)

```powershell
# Static analysis (JSON / Markdown / standalone HTML)
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --json --output report-static.json
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --format html --output report-static.html

# Full controlled behavioral observation (startup + registry + child propagation + extended CRT)
# Add --propagate-cross-arch to also relay x64 -> WoW64 x86 child processes
.\analyzer.exe run --exe C:\path\to\app.exe --end-target --capture-from-startup --trace-registry --propagate-children --extended-runtime-apis --duration-ms 5000 --json --output report-run.json

# Compare two reports (supports cross-revision diff, e.g. rev9 -> rev11)
.\analyzer.exe diff report-before.json report-after.json --format markdown

# Offline contract validation (supports rev4 through rev11)
.\trace_report_validate.exe report-run.json
```

## Fresh-clone build & verification

Requires Windows x64, Visual Studio 2022 (MSVC x64 & x86 tools), CMake >= 3.24, and Python 3. Detours 4.0.1 is compiled directly from vendored source (`third_party/detours/src/`).

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\DevBuildAndTest.ps1
```

This verifies pinned dependency SHA-256 hashes, builds x64/x86 fixtures, the sealed WoW64 x86 instrumentation sidecar, and Analyzer x64, executes all 15 CTest suites (including `V11-CONTRACT`), and runs the live V1.0 compatibility and V1.1 end-to-end acceptance matrices.

## Scope & non-goals

- Supports ordinary, non-protected x64 and WoW64 x86 executables under the current user.
- Does not perform privilege escalation, PPL/anti-cheat/DRM bypass, CIG signing-policy tampering (CIG-protected children safely fail-open and report `skipReasons.cig`), existing-PID injection, kernel hooking / `KUSER_SHARED_DATA` interception (explicitly declared via `KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE`), or any modification to system timezone, registry, or environment variables.
- Zero events in a window prove only `not_observed_in_window` for that bounded session, never that an application has no unexercised timezone code paths.
