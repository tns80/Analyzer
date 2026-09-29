# V0.3 S1.2 N4 threshold freeze

**PASS / FROZEN — V03-S1.2-N4-20260929-01 — 2026-09-29.** This is the sole effective freeze record. The earlier `n4-20260929/threshold-freeze-review.md` is a historical unapproved proposal/result, not a competing freeze. Approval: explicit user message authorizing the dual-cap scheme and fresh reruns. Execution and independent raw-evidence review: Codex, using separate test-driver and review implementations (not an independent human reviewer). This passes the threshold gate; it does not declare the whole N4 package, TR-046 or V0.3 complete.

## Final thresholds and change decision

| Item | Original provisional | Final frozen | Change / reason |
|---|---|---|---|
| Host cold-start handle growth | ≤2 | **≤10** at every after-cleanup sample | Explicitly approved relaxation. Prior cold +8 reproduced without attach; retained original failing data and investigation. This admits bounded startup cost and could also admit a one-time leak within that allowance; steady-state check remains mandatory. |
| Host steady-state handle growth | ≤2 over 20 cycles | **≤2**, exactly one separately recorded warmup then 20 measured cycles | Explicitly approved baseline definition; warmup is never counted among the measured twenty. |
| No linear growth | Required | Required for handles and retained Private Bytes | No relaxation. Full series plus pre-run positive monotonic/strong linear trend screen and independent inspection. |
| Retained host Private Bytes growth | ≤16MiB | ≤16MiB | Unchanged; enforce from both cold and warmup baselines. |
| Host trace Private Bytes increment | ≤128MiB | ≤128MiB | Unchanged; relative to same-binary Observer control. |
| Target agent Private Bytes increment | ≤96MiB | ≤96MiB | Unchanged; relative to unattached same fixture. |
| Worker Private Bytes peak estimate | ≤384MiB | ≤384MiB | Unchanged; absolute sampled peak. |
| Median added GetLocalTime time | ≤100µs/entry | ≤100µs/entry | Unchanged; five paired fixed-16-call runs per architecture. |

All S1.2 hard event/byte/buffer/duration limits and target safety/semantics/permission constraints remain unchanged. No elevation, debug privilege enable, target ACL workaround or target kill is introduced. Future TR-046 must consume this freeze ID/hash and final numbers, not original provisional values or a different warmup count. Later changes require explicit review and invalidation/retest of affected acceptance; never overwrite this frozen record.

## Actual fresh measurements

Each architecture has its own newly created target and persistent x64 host, an actual `warmup/` session and twenty `measured-1..20/` sessions. There are 42 real attach/stop sessions across architectures; original 20-cycle records were not relabeled. All entries match independent PID/TID/count/identity, all same Observer leases survive stop/detach, heartbeat/function checks pass, workers exit 0, targets naturally exit 0. No loss or unconfirmed cleanup. Current token is Medium, SeDebugPrivilege absent, before/after privilege listings identical.

| Target | Cold handles growth | Post-warmup maximum growth | Added µs/entry min / median / p95 / max | Host / agent / worker bytes peak metrics |
|---|---:|---:|---|---|
| x64 | 8 | 0 | 60.45625 / 61.2375 / 66.3625 / 66.3625 | 51552256 / 3624960 / 5464064 |
| x86 | 8 | 0 | 56.28125 / 65.775 / 69.09375 / 69.09375 | 52125696 / 3182592 / 9183232 |

All 21 after-cleanup handle counts are 64 on BOTH architectures (cold 56). Handle slope is zero. Retained Private Bytes fluctuate rather than rise monotonically: x64 R² 0.21497446, x86 0.08096364; the x86 2MiB single peak returns to approximately 1.25MiB. Neither meets the predeclared strong positive trend screen. Max retained growth from cold/warmup: x64 540672/315392 bytes; x86 1249280/999424 bytes. All far below 16MiB. Finite-run evidence does not prove absence of every possible leak.

Timing uses the SAME current host/worker/fixture hashes as the new resource runs. Five fresh pairs each: two native calls warm up the API, native 16-call QPC loop, real attach, one traced call warmup and traced 16-call QPC loop; independent review recomputes raw QPC differences. p95 is nearest rank across five pair means (therefore max). This is a low-volume bring-up baseline, not high-frequency/full-profile acceptance.

Memory uses Windows Private Bytes at nominal 10ms external samples and 5ms worker pipe waits. Scheduler, prepare and delivery gaps can miss peaks; metrics are explicitly estimates. The steady-state trend screen rejects positive monotonic growth or positive OLS slope with R²≥0.8; raw sequences were separately reviewed, not merely accepted from the driver's PASS label. Statistical screening is not a universal leak proof.

## Locked inputs and evidence

- Platform: Windows 11 10.0.26200; x64 host → actual x64 and x86 targets.
- Fixed MSVC 19.44.35229 / SDK 10.0.26100.0; source-built Frida 17.18.0 policy-constrained core/helper/agents unchanged from their audited inputs.
- Current host SHA256: `b3910b85e6faf918356416c89f33530d3d89e9d1801ffc25260f86eb19fdca98`.
- Current normal worker SHA256: `677caf68418cd9e7521df206797c66f9c93842f8d2bbb7a0f1cba2aa071079db`.
- x64 fixture SHA256: `bd89a1eb9a1cee428c243bc04d16ee3e8814a336d63c0c2a1e8446366f9e3996`.
- x86 fixture SHA256: `602419655dd4d0e48e0ad90f29af7b38b5cb57cf12b9694f018763fea721cabd`.
- Current build/configuration/source/native-agent/helper hashes: `host-build/host-build.json` and `audit/incremental-gate.json` (six reused N3A components plus current inputs).
- New resource raw logs: `x64-resources/` and `x86-resources/`, including separate Observer controls, all 21 session directories, wire logs, samples, independent fixture oracle and natural exits.
- New timing raw logs: `paired-baseline/`, ten fresh pairs.
- Independent review: `independent-review.json`; SHA256 `2e710f358e7930b82faef059717b848f92c37d6802995cdbb8c1906d7b2e7d52`.
- Approval and PRE-RUN method: `authorization-and-method.md`; SHA256 `e2b6e6e50c02204a8b45586649ace1fea25ee1a9fa0b8556a4caf9cccaae5ae4`.
- Machine-readable thresholds: `thresholds.json`; SHA256 `1413162aadd09b99604731abdcd39d93b5bf9713afaba72800ccec31f2cd9335`.
- Pure resource-rule negative tests: `resource-rules-tests.log` (7/7 PASS). Existing PB-001..008 minimal functional evidence retained and verified; no blanket rerun of N2/N3A.

## Gate outcome and next work

PB minimal functional gate: PASS. Dual-cap/no-linear-growth/target-safety/remaining memory/time bring-up checks: PASS. Threshold freeze: PASS. Earlier N4 threshold BLOCKED is resolved by explicit approval and these new real measurements, not by editing old outcomes.

Full N4 normalized/aggregate/caller/thread matrices remain separate work before N5 readiness. Full-profile performance, high-frequency limits, commercial applications, complete mandatory TR and V0.3 completion remain NOT_RUN. Do not interpret this baseline as their acceptance.
