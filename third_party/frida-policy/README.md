# Frida policy build inputs — V03-S1.2

Policy: `analyzer-observe-only-1`. Fixed frida-core 17.18.0 commit `0602e5dca4c9d7be6098fc319edf978724dabeab`; Gum and recursive releng revisions are in the evidence source lock. This is a source build, not an upstream stock core/devkit fallback.

Current evidence: `artifacts/v0.3/n3a-20260928/`. Actual component and embedded-asset hashes are in `validated-build-manifest.json`; source call-path analysis is in `reachable-policy-audit.md`. License provenance/classifications and original texts are in `dependency-license-manifest.json` and `notices/`. The SDK/toolchain archives contain build tools and third-party libraries; their fixed hashes and 2,204 verified extracted regular files are recorded separately. The normal `.frida.in` path expansion is reproduced from pinned releng/deps.py when validating extracted inputs.

## Reproduce the policy inputs

Use the existing fixed checkout. `tools/PrepareFridaPolicy.py` validates upstream and all current patch files before writing the ten-file policy patch. `tools/PrepareFridaReleng.py` validates releng and applies the explicit toolchain pins plus the external-build-directory devkit header correction. Both preserve unexplained changes by failing before writes.

`releng-build.patch` / `releng-patch.json` are the current combined build-only amendment. `releng-toolchain-lock.patch` is retained as the original configure-attempt evidence; do not apply both patches cumulatively. `build-toolchain.json` retains that original patch hash as historical provenance; the current combined patch hash and per-file hashes are authoritative in releng-patch.json.

`tools/ConfigureFridaPolicy.ps1` checks policy and releng inputs, supplies the fixed MSVC/SDK/Python paths, and captures exact options. Use `-CompileOnly` to compile an already configured checkout. Current core/helper/agent outputs are complete; do not rerun a full build without an input/output discrepancy. The sole post-recovery devkit repair regenerated `core-devkit` after its generated umbrella header was wrongly excluded by the upstream path filter. The core/agent/helper objects were reused.

`tools/BuildFridaWorker.py` compiles the isolated x64 worker against this source-built devkit and existing pinned JSON header. No change to the V0.1/V0.2 CMake targets, dependency lock or normalized interfaces is required. `tests/trace_worker_policy.py` only exercises own-process private transport/entry behavior; it has no target argument or attach implementation. N3A worker start reports BACKEND_UNAVAILABLE; N3B must implement the actual fixed session engine and re-audit the changed worker before any attach. Do not count bootstrap tests as N3B or complete TR-035.

`tools/AuditFridaPolicy.py` checks revisions, patch bytes, source mutations, both architecture configurations, tool hashes, component architecture, embedded-copy equality, notices and actual focused-test binary identity. `tools/VerifyFridaBundles.py` separately checks extracted build dependencies. Neither a string scan nor these automatic checks replace the source reachability review.

## Recorded limitations

First compilation preceded completion of the dependency notices checklist. It is retained as a provisional attempt, not retrospectively represented as a passed pre-build gate. Subsequent closure verified the exact unchanged build inputs and artifacts; in accordance with the recovery instruction these components were reused instead of an unnecessary full rebuild. All earlier configure/generator/validator failures remain in raw logs.

Fixed inputs and a repeatable build recipe are recorded; byte-identical rebuilding across timestamps/machines is not claimed or tested. No attach, hook, commercial application or full target-safety test occurred in N3A. LGPL/GPL/component obligations are not erased by the Frida wxWindows exception: final distribution must include the applicable notices and corresponding source/relink materials required by each linked dependency. The V0.3 release package and license-delivery acceptance remain NOT_RUN.
