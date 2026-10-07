# Analyzer

English | [简体中文](README.zh-CN.md)

A Windows x64 analysis tool combining static executable inspection, runtime process observation, and bounded behavioral evidence for timezone-related Win32 APIs.

**Version:** [v0.4.0](https://github.com/tns80/Analyzer/releases/tag/v0.4.0) · **Platform:** Windows x64 · **Runtime backend:** Microsoft Detours 4.0.1

Use Analyzer to distinguish executable metadata, observed process/module presence, and API entries captured during a defined observation window.

## What Analyzer does

- **Static inspection:** inspect PE headers, normal imports, version resources, and companion-file metadata.
- **Runtime observation:** collect read-only process/module snapshots and correlate them with static evidence.
- **Controlled behavioral observation:** launch one native x64 executable under observation and collect entries to a fixed four-API timezone/local-time profile.
- **Evidence and validation:** produce an evidence-linked Revision 6 JSON report and validate it offline.

Static hints and process/module snapshots do not prove that an API was called. Behavioral collection is limited to the profile below; arbitrary API selection is unavailable.

| Capability | V0.4 |
|---|---|
| Static executable analysis | YES |
| Runtime process/module observation | YES |
| Static/runtime correlation | YES |
| Controlled root launch | YES |
| Timezone API behavioral observation | YES |
| Evidence-linked report | YES |
| Offline validator | YES |
| Existing-PID behavioral attach | NO |
| Child propagation | NO |
| Registry behavioral tracing | NO |
| x86/ARM64 runtime instrumentation | NO |

## Quick start

1. Download **[Analyzer-0.4.0-win-x64.zip](https://github.com/tns80/Analyzer/releases/download/v0.4.0/Analyzer-0.4.0-win-x64.zip)** from the [v0.4.0 release](https://github.com/tns80/Analyzer/releases/tag/v0.4.0).
2. Extract it into an **ASCII directory**, such as `C:\Tools\Analyzer`. Keep `analyzer.exe` and `analyzer-m1-instrumentation.dll` together.
3. Use Windows x64 with an installed **x64 Visual C++ Runtime / UCRT**. The ZIP does not install system dependencies. Choose an ordinary, non-protected native x64 executable that the current user can run. Unicode target EXE paths are supported.

Open Command Prompt in the extracted directory and run:

```bat
analyzer.exe --help
analyzer.exe analyze C:\Windows\System32\ping.exe --json
analyzer.exe run --exe C:\Windows\System32\ping.exe --end-target --duration-ms 3000 --json --output new-report.json -- -n 3 127.0.0.1
trace_report_validate.exe new-report.json
```

In PowerShell, prefix the executable names with `.\`. `new-report.json` must not already exist.

`analyze` inspects the file without launching it. `run` launches the selected program and requests behavioral observation. The validator checks the saved report offline.

### Run behavior

| Setting | Behavior |
|---|---|
| Target | Absolute native x64 EXE path; explicit `--end-target` required |
| Working directory | Target EXE directory |
| Environment and launch | Environment inherited unchanged; no shell |
| Streams | Target stdin/stdout/stderr isolated through NUL; with `--json`, Analyzer JSON goes to stdout and diagnostics to stderr |
| Output file | Must be new; existing files are never overwritten |
| Observation duration | `--duration-ms`: default 1000 ms; allowed 100–10000 ms |
| Retained event limit | `--max-events`: allowed 1–1024 |

The selected root exits naturally or is ended through its retained process identity/handle. V0.4 has no detach-and-keep-running mode.

## Behavioral API profile

The fixed profile is `v04-win32-tz-1`. Events record **function entry** and the following context classification:

| Win32 API | Recorded context |
|---|---|
| `GetLocalTime` | System-default context: `system_default_requested` |
| `GetTimeZoneInformation` | System-default context: `system_default_requested` |
| `GetDynamicTimeZoneInformation` | System-default context: `system_default_requested` |
| `SystemTimeToTzSpecificLocalTime` | Timezone argument `NULL` → `system_default_requested`; non-NULL → `explicit_argument` |

For the conversion API, only timezone-argument nullness is classified. Instrumentation does not inspect pointer contents or `TIME_ZONE_INFORMATION` contents, and records no pointer addresses, return values, caller stacks, or caller modules.

An entry event does **not** establish API success, a returned time/timezone value, application adoption of a timezone, or a conversion result.

## How it works

```mermaid
flowchart LR
    A["Target EXE"] --> B["Analyzer controller"]
    B --> C["Controlled suspended launch"]
    C --> D["Detours instrumentation DLL"]
    D --> E["Bounded shared-memory event transport"]
    E --> F["Evidence / Revision 6 JSON report"]
    F --> G["Offline validator"]
```

The controller verifies the root identity and DLL readiness before opening recording. It then closes recording, drains events, and reports root-exit/resource-cleanup confirmation. This is a bounded observation lifecycle, not a general sandbox or debugger.

## Understanding the results

| Result | What it establishes |
|---|---|
| Validated positive event / `observed` | An approved API entry was observed in the session's observation window |
| Complete, lossless zero-event window / `not_observed_in_window` | No approved entry for that API was observed in that window |
| Incomplete, lossy, or failed zero-event observation / `unknown` | Coverage is insufficient to establish a negative finding |

**Zero events never prove that an application never uses an API.** Startup before the recording gate opens (`OPEN`) is outside coverage. Verified positive facts may remain valid in a partial session.

Inspect each capability's status and its linked evidence, together with the window, loss, and cleanup fields. Static/runtime facts can remain useful when behavioral observation is unavailable.

## Supported scope

V0.4 supports **Windows x64**, the **current user**, and **one ordinary non-protected root executable launched under observation**. Behavioral collection uses the fixed four-API profile, with Revision 6 reports and offline validation.

## Current limitations

The following are unsupported or deferred in V0.4:

- **Platforms:** x86 runtime instrumentation and ARM64.
- **Acquisition:** existing-PID behavioral attach, child propagation, runtime arbitrary API selection, and Frida fallback.
- **Evidence:** Registry behavioral tracing, CRT observation, caller stack/module capture, and kernel instrumentation.
- **Protected targets and compatibility:** elevation/protection bypass, PPL, anti-cheat, DRM, and commercial compatibility certification.

Runtime process/module observation of an existing process is distinct from behavioral attach. These limitations are not promises of future support.

## Reports and validation

Public V0.4 reports, including behavioral reports, use **`schemaVersion = 1`** and **`schemaRevision = 6`**. Evidence references connect observations to their facts.

Baseline input remains **revision2-only**; a new Revision 6 report cannot be supplied as a baseline. The offline validator supports Revision 6, retains the historical revision4/5 validation semantics, and rejects unknown report revisions.

See the [Revision 6 JSON schema](schema/report-revision6.schema.json) and [report contract](V0.4_REVISION6_CONTRACT.md). The contract file is a historical foundation record; its stage-status statements are not the current release status.

## Release

Latest release: **[Analyzer V0.4.0](https://github.com/tns80/Analyzer/releases/tag/v0.4.0)**.

Package: **Analyzer-0.4.0-win-x64.zip**. The release ZIP is the recommended entry point for ordinary users.

SHA256:

```text
f537a54476e1cc8fd03ae305dbfdedd4df1009cf75d105bcb00d7f6605ded55d
```

## Development

The v0.4.0 release binaries are the recommended user entry point. Source build and test documentation is being consolidated.

The post-release reproducibility audit identified a released test-source completeness defect in the documented developer [BuildAndTest workflow](tools/BuildAndTest.ps1). This limitation does not change the frozen release binary certification. A fresh-clone build-and-test pass is not claimed.

## Technical records

V0.4 is complete under its frozen Detours plan. These records describe that bounded release scope:

- [Formal release-package guide](dist/v0.4-detours-final-20261007-01/Analyzer-0.4.0-win-x64/README_V0.4.md)
- [Frozen V0.4 Detours plan](V0.4_DETOURS_PLAN.md)
- [V0.4 completion record](V0.4_COMPLETION_RECORD.json)
- [Frozen acceptance mapping](V0.4_ACCEPTANCE_MAPPING.json)
