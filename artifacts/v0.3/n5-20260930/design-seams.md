# N5 design / oracle freeze — V03-S1.2

Baseline ec0f5c6. No backup branch consulted. This is N5 implementation evidence, not a specification amendment.

Unresolved initial descriptions use the existing immutable BindingRegistration. The host retains unavailable status, zero windows, and a terminal description. Logical identity is process + api/candidates + apiModule; the export path is resolution evidence, not logical identity. Missing UCRT generation 0 never opens a window. Actual late load registers generation 1 with actual module/path/address and a new bindingId; unload closes it; reload registers generation 2. ACK precedes interception/window, including late load. Existing transport serializes registration/coverage/events; no second ready. Same immutable registration is idempotent. No old description is reopened. Missing UCRT alone does not make session partial; real late-load gaps remain partial coverage. No normalized/public fields or schema changes.

Independent oracle: tests/trace_timezone_fixture.cpp compiled using SDK 10.0.26100.0, MSVC 14.44.35207, /MT, x64 and Win32. Calls are made through GetProcAddress with decltype of the SDK declaration, not Analyzer metadata. The fixture records each completed actual call, TID, return/output/lastError, heartbeat and controlled natural exit. Expectations are fixed command inputs and independent per-call records; Analyzer never consumes oracle data.

Win32 uses WINAPI (x86 stdcall, x64 Windows ABI). DWORD/BOOL/long/int are 32-bit, USHORT 16-bit; pointer width is 8/4. _localtime32/_mktime32 use __time32_t (4 bytes), _localtime64/_mktime64 use __time64_t (8 bytes) in both architectures. UCRT uses __cdecl. All declarations are checked by compilation against the pinned SDK; no time_t architecture inference.

| API | SDK return / arguments | timezone pointer index |
|---|---|---|
| GetTimeZoneInformation | DWORD(TIME_ZONE_INFORMATION*) | none |
| GetDynamicTimeZoneInformation | DWORD(DYNAMIC_TIME_ZONE_INFORMATION*) | none |
| GetTimeZoneInformationForYear | BOOL(USHORT,DYNAMIC_TIME_ZONE_INFORMATION*,TIME_ZONE_INFORMATION*) | 1 |
| GetLocalTime | void(SYSTEMTIME*) | none |
| SystemTimeToTzSpecificLocalTime | BOOL(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,SYSTEMTIME*) | 0 |
| SystemTimeToTzSpecificLocalTimeEx | BOOL(const DYNAMIC_TIME_ZONE_INFORMATION*,const SYSTEMTIME*,SYSTEMTIME*) | 0 |
| TzSpecificLocalTimeToSystemTime | BOOL(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,SYSTEMTIME*) | 0 |
| TzSpecificLocalTimeToSystemTimeEx | BOOL(const DYNAMIC_TIME_ZONE_INFORMATION*,const SYSTEMTIME*,SYSTEMTIME*) | 0 |
| FileTimeToLocalFileTime | BOOL(const FILETIME*,FILETIME*) | none |
| _localtime32 / _localtime64 | tm*(const __time32_t* / const __time64_t*) | none |
| _localtime32_s / _localtime64_s | errno_t(tm*,const __time32_t* / const __time64_t*) | none |
| _mktime32 / _mktime64 | __time32_t / __time64_t(tm*) | none |
| _tzset | void(void) | none |
| _get_timezone / _get_dstbias | errno_t(long*) | none |
| _get_daylight | errno_t(int*) | none |

Counts: each of 19 APIs, each architecture, single thread N=1 and N=7; each API four threads N=5 yields 20 direct fixture entries in four TID groups of 5. Five timezone-pointer APIs also receive null and explicit structures obtained by the fixture before ready using the ordinary system query APIs. Product checks only pointer nullness. UCRT context unknown. Nested other APIs remain separate raw facts; direct-entry counts use fixture caller and named API. Static CRT and inline surface names are outside dynamic UCRT coverage. Fixture never changes TZ, environment, registry, system timezone/time, privilege, ACL or target protection. Initial oracle attempt using an empty explicit timezone key failed ForYear with ERROR_FILE_NOT_FOUND; retained as fixture-input failure, corrected before any attach.

Resolver selects actual KernelBase export when present, then Kernel32; logical Win32 apiModule remains kernel32.dll. UCRT only existing ucrtbase.dll. Only loaded module export metadata and actual returned addresses are used. Forwarder strings are direct PE export facts, bounded to eight hops, with loop/unknown-chain preservation. API-set loader mapping is accepted only from an actual already-loaded module handle; no guessed redirect or LoadLibrary. Same-address candidates are sorted and ambiguous, one listener; distinct nested APIs stay distinct.

Order: seam tests → dual-architecture fixture/oracle → resolver/context tests → existing agent/worker registration/ACK/lifecycle → offline and affected regression → rebuilt native provenance/policy audit → small x64 then x86 REAL_OS → full N5 matrix → evidence/checkpoint/push/handoff/STOP. All required results remain NOT_RUN until their actual evidence exists; no N6 work.
