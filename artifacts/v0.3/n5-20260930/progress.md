# V03-N5 timezone profile — in progress

Start checkpoint: `ec0f5c6` (N4 PASS, pushed to origin/v0.3-s1.2). Existing PB and approved threshold freeze remain PASS; no renewed authorization required.

First executable step: build the controlled dual-architecture profile fixture, verify the fixed SDK signatures and actual exports, and run its independent uninstrumented null/non-null and UCRT oracle. Next implement the fixed 9 Win32/10 UCRT profile with registration ACK before coverage/events and dynamic generation lifecycle. Rebuild/audit affected worker/host before any new N5 attach. No full profile attach has yet run.

Pinned SDK 10.0.26100.0 timezoneapi.h marks the five timezone arguments optional. Microsoft Learn source pages checked 2026-09-30:
- https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-gettimezoneinformationforyear — null pdtzi uses current timezone, argument index 1.
- https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-tzspecificlocaltimetosystemtimeex — null uses current timezone, argument index 0.
- https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-systemtimetotzspecificlocaltimeex — argument is optional; this page does not itself explain null behavior. Do not infer a runtime PASS from that omission; fixed-SDK actual paired fixture must verify it.

No product arguments, outputs, TZ/environment or errno values will be collected. The owned fixture independently checks its own calls/outputs/error state for acceptance, which is separate from Analyzer collection. UCRT is loaded by the owned fixture, never by Analyzer to force availability. Static fixture CRT permits testing late UCRT load/unload without replacing system binaries.

Current status: N5 incomplete; product profile, real late binding, full per-API dual-architecture acceptance NOT_RUN. Current branch has no N5 checkpoint until the package passes.

## Actual preflight results

Both `x64-unattached/result.json` and `x86-unattached/result.json` PASS. Each static-CRT fixture begins without ucrtbase, resolves all 9 Win32 and 10 UCRT exports, performs 24 direct scenarios twice across actual UCRT unload/reload, and exits naturally 0 with advancing heartbeat. Five null/non-null outcome pairs agree on this machine, including ForYear/Ex; localtime32/64 secure/nonsecure pairs agree. These are actual uninstrumented oracles, not hook/trace acceptance or full TR-008/009 1/7 passes.

Current fixture hashes: x64 `334e4c30301fce3ec7037a27383a9e9e9cddf181f0188e6866be85fb68277bd5`; x86 `0a55e1d92fdd83a3f0afb544b7acae440f3f208ca6b1e50d09740879448c6dec`. Build manifest locks fixture source, CMake, SDK timezoneapi.h/ucrt time.h and build configuration. The existing fixture errno field is its static CRT; later ABI/error pairing must ALSO observe the dynamically loaded UCRT's own errno, not confuse the two.

Pinned native unload safety review: gum/gummoduleregistry.c calls `_gum_interceptor_forget_all_hooks_in_range` at module removal (line 388); guminterceptor.c lines 1336 onward discard matching contexts, and `gum_function_context_discard` clears activated without scheduling a write to unmapped code. The ordinary detach restore path would otherwise abort if page protection failed, so the module-registry ordering must be preserved in the implementation/audit and exercised by actual late-load/reload fixtures. This source review is not a behavioral PASS.

Next executable action: implement fixed profile resolution and per-binding initial/dynamic ACK/coverage state in the existing private agent/worker; add a normalized no-window coverage representation for unresolved/failed bindings (public windows remain empty, never fabricated). Test registration-before-reference and late generations offline before rebuild/incremental audit and new real profile attach. No current demonstrated failure or scope/contract conflict; no user action is needed.
