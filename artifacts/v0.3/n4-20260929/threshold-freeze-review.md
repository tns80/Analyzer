# N4 threshold review — NOT FROZEN

2026-09-29; V03-S1.2 §8.1 and Execution Plan §2.2. **Status: BLOCKED.** This is a concrete review proposal, not an approved threshold-freeze record. No specification, mandatory TR, performance threshold or measurement definition is changed by this file. PB-001..008 minimal functional gate is PASS; full N4 expansion, N5, TR-046 and V0.3 completion remain NOT_RUN.

## Measured facts

N3B checkpoint `be37b35` retains five paired low-volume GetLocalTime runs per architecture. Added µs/entry x64 min/median/p95/max: 47.05 / 50.31875 / 60.05 / 60.05; x86: 54.0875 / 58.01875 / 73.7625 / 73.7625. One pair is the mean of the fixed 16-call QPC loop; p95 is nearest rank across five pairs. Original worker/fixture hashes are in that record. These are not measurements of every later binary. The N4 normal script/hot callback is unchanged; its worker changes the prepare-time identity predicate, separately audited and tested.

N4 current resource runs use the normal worker `677caf68418cd9e7521df206797c66f9c93842f8d2bbb7a0f1cba2aa071079db`, host `cd371b2b90ce41cd82c65e58b255a3fd7ca976edefd89156ab6b1638a8b78b93`, and separately locked x64/x86 RVA fixtures. Exact gate, build, toolchain and evidence hashes are in `n4-result.json` and `audit-normal-02/incremental-gate.json`. Private Bytes sampled externally at nominal 10ms and in pipe waits at nominal 5ms; scheduling/prepare gaps may miss peaks. Each architecture uses one persistent host and one persistent owned target for 20 sequential minimal sessions, with a separate same-host-binary Observer-only control.

| Measurement | Provisional budget | x64 actual | x86 actual | Review state |
|---|---:|---:|---:|---|
| Host trace increment, bytes | 134217728 | 34455552 | 51208192 | Measured below budget; not frozen |
| Target agent increment, bytes | 100663296 | 3694592 | 3383296 | Measured below budget; not frozen |
| Worker peak estimate, bytes | 402653184 | 5423104 | 9302016 | Measured below budget; not frozen |
| Host cold-start → after20 handles | ≤2 increase | 56 → 64, **+8** | 56 → 64, **+8** | **FAIL against provisional value** |
| Host cold-start → after20 Private Bytes | ≤16777216 increase | 856064 → 1245184, +389120 | 847872 → 1310720, +462848 | Measured below budget; not frozen |
| After-first → after20 handle series | No linear growth | All 64 | All 64 | No growth observed; only 19 intervals after first |

All 40 sessions matched real PID/TID/event/lease, stopped/detached, retained target function/heartbeat and ended with natural target exit 0. Execution PASS does not mean resource-budget PASS. Initial `x64-resources-01` also reported +8 and is retained unchanged.

## Investigation before proposing an adjustment

* Observer-only control: +5 handles after initialization, then stable. No Frida worker is created.
* Observer/hash/nonce-only control: +5 overall, then stable; returns before worker construction. Hash and nonce stage counters are retained.
* Worker-only control: +8 after first, unchanged for all 20 cycles. It sends only describe/ACK/stop; no prepare, Frida initialization, identity payload, attach or hook is reached.
* Independent diagnostic enumerated all own handles (reported count matched enumerated count) before and after the worker-only calls. Eight persistent additions: 3 EtwRegistration, 2 Key, 2 File, 1 WaitCompletionPacket; identical handles/types after the second call. No new Process, Job or Thread object remained. This is object-type observation, not proof of each object's internal owner or absence of all other possible leaks. Key/ETW registration types do not mean this project implemented Registry Trace or ETW collection.
* Observer lease, snapshots, worker process/thread, Job and pipes use scoped ownership. Original N2 core and root CMake remain byte-identical to `41cf079`. The diagnostic does not close runtime-owned handles or alter existing architecture to suppress a measurement.
* These results reproduce the cold-start growth without instrumentation and support a one-time runtime/platform initialization explanation. Exact ownership of the File/Key/registration objects remains unproven; the original cold-budget failure is not erased.

The diagnostic is an isolated artifact, not a product API. It queries only its own candidate handles via GetHandleInformation and object types with the documented [NtQueryObject](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryobject); bounded enumeration coverage is explicitly checked. No system-wide handle enumeration, handle closure, target permission changes or privilege enable. Its initial include-path build failure and repaired build are both preserved.

## Proposed decision requiring explicit review

Recommended for review, **not applied**:

1. Preserve the ≤2 handle-growth allowance over **20 measured attach/stop cycles after exactly one separately recorded warmup cycle**; preserve no linear growth and ≤16MiB private-memory growth.
2. Add an independently enforced cold-start cap of **≤10 handles** through warmup and all measured cycles. This replaces the current cold-start interpretation of ≤2 with the observed +8 initialization allowance plus the existing +2 tolerance. It is explicitly a relaxation of the cold-start bound, not a claim that 8 ≤2. The post-warmup allowance remains strict; both caps must pass.
3. Keep 100µs/entry, host128MiB, agent96MiB, worker384MiB unchanged. All hard queue/event/byte/duration limits, target survival, semantics and permission constraints remain unchanged.

Reason/impact: separate fixed startup cost, already observed without attach, from repeat-session growth while still bounding total growth. Risk: a one-time leak within the extra startup allowance could be hidden; current object-type evidence does not eliminate that risk. Rejecting this proposal leaves the original cold-start ≤2 gate blocked and requires further ownership/implementation investigation; no N5 work may use the existing data as a pass.

If approved: implement the explicit dual-cap oracle, run **new** 1-warmup+20-measured sequences for both architectures and current binary hashes, refresh the current-binary paired timing baseline, independently review all numbers, then write the sole actual `threshold-freeze.md` and its hash. Existing 20-cycle runs cannot be relabeled as 21-cycle tests. Approval of this proposal alone is not PASS and does not authorize skipping reruns. If any cap or target-safety check fails, retain failure and stop the affected gate.

Evidence: `x64-resources-02`, `x86-resources-02`, `input-controls-01`, `worker-controls-01`, `handle-controls-01`, plus unchanged initial resource run and N3B paired baseline. Raw source/build snapshots remain available. No final freeze record exists.
