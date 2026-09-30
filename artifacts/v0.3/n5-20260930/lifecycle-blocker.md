# V03-N5 lifecycle blocker — 2026-09-30

N5 **BLOCKED**. This is a mandatory REAL_OS fixture/backend prerequisite failure, not a normalized contract conflict and not a failed N4 threshold freeze. All partial source and failed attempts are retained. No further attach, complete checkpoint, push or N6 work is authorized by this result.

## Direct observations

1. The /MT fixture independently reports `ucrtInitiallyLoaded=false` before attach on both architectures. Its unattached 144-case oracle passes, including owned UCRT load/free/reload and natural exit 0: [oracle-unattached-final/result.json](oracle-unattached-final/result.json).
2. In [bootstrap-stage-x64/session/result.json](bootstrap-stage-x64/session/result.json), the fixed script's first module enumeration, before its identity NativeFunction calls and profile resolver, already sees UCRT. `bootstrapFacts.beforeIdentity.ucrt=true`, `afterIdentity.ucrt=true`; dbghelp is absent in both. All ten UCRT registrations are legitimately `export_address`, generation 0. The corresponding [independent fixture log](bootstrap-stage-x64/oracle.jsonl) proves the earlier missing state. GetLocalTime's one-call trace, cleanup, heartbeat, post-detach call and natural exit 0 pass in this same session.
3. Two required lifecycle attempts failed waiting for generation 1, because UCRT was already present at initial ready. They never reached lifecycle call/unload/reload validation: [first](lifecycle-first-x64/result.json), [after module-cache correction](lifecycle-x64-module-timing/result.json). Both target processes naturally exited 0 and session cleanup completed. These FAIL attempts are not rewritten as successful negative tests.
4. [loader-diagnosis/result.json](loader-diagnosis/result.json) saves 16 actual PE/import reports and hashes. Both rebuilt native agent DLLs import SHLWAPI, DNSAPI, WS2_32, SHELL32 and ole32 through the normal import table. Those exact system DLLs import `api-ms-win-crt-*`. Read-only GetModuleHandleW/GetModuleFileNameW in the **audit's own x64 process**, without LoadLibrary, resolves all four encountered CRT contracts to system `ucrtbase.dll`. This is static dependency / own-process evidence, not target module-memory inspection or an x86 runtime mapping claim.

The normal import dependency graph explains the x64 pre-script load: agent → imported system DLL → CRT contract → UCRT. The exact first system DLL to cause the loader's UCRT acquisition was not individually instrumented. The x86 graph is also present in actual PE files, but no x86 pre-bootstrap diagnostic session is claimed. The mandatory x64 lifecycle precondition already fails and blocks N5 completion.

## Why agent/model changes cannot resolve this prerequisite

The normalized initially-unavailable description, zero windows, terminal placeholder, new registration/generation, registration ACK and stale-generation rejection pass controlled tests. A correction allowing the observed native module object to resolve late exports also passes controlled stale-cache tests. Neither changes the loader's existing eager dependencies. Reporting ten unavailable registrations despite actual loaded exports would falsify evidence. Treating the agent's bootstrap load as a fixture's late load would not prove required post-recording registration/unload/reload. Force-freeing a native dependency, reusing an old bindingId, bypassing ACK or falsifying a coverage window is unacceptable.

## Minimum unresolved engineering decision

Review whether a constrained native build can avoid target-side eager UCRT dependencies while preserving the same pinned source/toolchain, safety policy and required initialization semantics. No alternative native link/source recipe was implemented in this run. No dependency lock or policy patch was changed.

Standard MSVC delay loading is only an **unimplemented candidate**, not an established safe fix. It requires a new explicit link recipe and examination of all DLL initialization/constructor call paths; delay-loaded entry points must not be called in DllMain and Kernel32 cannot be delay-loaded. Delaying an import alone does not prove that startup will not call it. See Microsoft's [delay-load constraints](https://learn.microsoft.com/en-us/cpp/build/reference/linker-support-for-delay-loaded-dlls?view=msvc-170) and [DllMain restrictions](https://learn.microsoft.com/en-us/windows/win32/dlls/dllmain). Do not silently amend the locked native initialization route or run a risky target experiment to force PASS.

If this prerequisite cannot be met safely with the approved route, the requirement/backend conflict must return to explicit review. Do not widen S1.2, change the contract, weaken safety gates/frozen budgets, substitute another module as UCRT, or mark TEST_SEAM as REAL_OS.

## Scope of the existing audit PASS

[Native manifest](native/validated-build-manifest.json): 175 records PASS; fixed source/Gum/releng commits, policy/releng patches, 2,204 extracted bundle files, helpers/agents/embedded copies, notices and no-target checks. [N5 pre-attach gate](pre-attach-gate.json): 299 records PASS. These approve the actual provenance/safety inputs used before the diagnostic attach; neither proves missing-UCRT lifecycle compatibility. The historical N3A/N4 PASS records remain unchanged.

The original [design seams](design-seams.md) and [source reachability review](incremental-source-review.md) describe implemented intended lifecycle paths, not completed REAL_OS lifecycle acceptance. This blocker supersedes any assumption there that a /MT fixture will remain UCRT-free after the current native agent loads.
