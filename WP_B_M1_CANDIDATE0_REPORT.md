WP-B/M1 FAIL

Candidate 0's first formal session failed in Analyzer's own DLL preflight, before Detours launch. The five-session group stopped permanently at session 1. No Fix Round was executed. No backend feasibility conclusion can be drawn.

## 1. Start identity and historical protection

Independent repository: C:/Users/a6044/Documents/ChatGPT/Analyzer-V0.4.
Branch: codex/v04-wpb-m1.
WP-A checkpoint: 73a583d184d1e34a313bd5f5edc681e06f17fa81.
Checkpoint tree: 8602eed51bc115cb787083f523082a39b376db46.
Checkpoint parent: 91e37f4e64eed624d45f1def983ca2ec5b7f7e32.

Before M1 mutation, five preexisting prerequisite records were inventoried by path, size and SHA256. The inventory was marked read-only:
wp-b-evidence/candidate0/preexisting-record-inventory.json.
Inventory SHA256: 042275bd79beba35c4af697ef3ceda8c95bc3419c3d7fdfacefcd209b9aa3839.

| Preexisting record | Size | SHA256 |
|---|---:|---|
| WP_B_M1_REPORT.md | 4736 | 83aabfb6b72358924e4daa74d886d0335a0c01975354c18f3ed9ad91f56438c9 |
| wp-b-evidence/WP_A_CHECKPOINT_COMMIT.log | 13412 | 4e0fda080277613af81629b4081c15fda411e10281ba61f4f83c2f253ee250ac |
| wp-b-evidence/WP_A_CHECKPOINT_PENDING.json | 23506 | 6910f5cf9e8bf427c3f881e824670a8eaa782381bea9354e5e5d500919a1993e |
| wp-b-evidence/WP_A_CHECKPOINT_RESULT.json | 1778 | 7aba68eca302cc5dd7a602ad948048a7d324f48c4f417b079047db55354f161d |
| wp-b-evidence/WP_A_CHECKPOINT_STAGED_AUDIT.json | 38502 | 045483361f69cd9d6f7087f9cbc00206aad86c1d584c406190c26ed35e01d312 |

All five were hash-checked after Candidate 0 execution: unchanged.
Old BLOCKED records were not deleted, amended or rewritten as PASS.
They remain separate from this Candidate 0 FAIL and do not consume a Fix Round.

## 2. Detours identity

Upstream: https://github.com/microsoft/Detours
Tag: v4.0.1.
Full commit: e4bfd6b03e50de46b47abfbd1e46b384f0c5f833.
Actual upstream Git tree: 600b4d42793cbefd55070c43b8d4b3d4a569cb8c.
Vendored source-set SHA256: 157e4261f875b2a0f06812fec99b989177cd1139ea4f8f75b9b7ecb0003a2699.
The set is the canonical JSON of 18 path/SHA256/size records; exact records are in detours-source.json.

Fixed src files, root system.mak, README.md, CREDITS.TXT and complete LICENSE.md were copied without source edits.
[Official pinned license](https://github.com/microsoft/Detours/blob/e4bfd6b03e50de46b47abfbd1e46b384f0c5f833/LICENSE.md): MIT.
License SHA256: b301808b732cfaa60df2b4b422d78cd97d2a15058b207e7e33f0535ba5170dd6.

Official x64 build: vcvars64.bat, then src/Makefile:
nmake /nologo /f Makefile DETOURS_TARGET_PROCESSOR=X64 all.
MSVC 19.44 / library manager 14.44.35229.
Official flags remain /W4 /WX /Zi /MT /Gy /Gm- /Zl /Od and upstream definitions.
Build outputs are under build/detours-official; source vendoring remains separate.
detours.lib size: 770792.
detours.lib SHA256: 693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842.
Core modified: NO. All 18 vendored inputs and frozen library were verified after execution.

The first build-wrapper invocation failed before compilation because of Windows quoting. Its log is preserved as detours-build.log. The corrected batch wrapper built successfully; detours-build-02.log is preserved. This occurred before candidate formation and did not start a runtime session or consume a Fix Round.

## 3. Frozen Candidate 0 identity

Candidate ID:
0d0268485b3404a0955a938a3fd8e984181c566c2cbe072c9f104b0bd898c34c.

M1 compile-time profile: v04-m1-getlocaltime-1.
Only ID0 GetLocalTime; system_default_requested.
Build/source identity:
37288c4abe99c58be8bce2865f17ef662e9ddd603333ba414900d27556e08441.

| Artifact | SHA256 |
|---|---|
| Analyzer | 215a54a2896283c864706bb64a9322acfe319d77205e71b6a4ba59f964df4429 |
| Instrumentation DLL | b3b8dc5568c468e082fde9577e55b78735063a15e5910e4456d84c48445ed522 |
| Single fixture | 1290c843ee5485f68b84f4c6f8f010dc6ec2ea1a4c5e190a8fb8d635c99a7f2f |
| detours.lib | 693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842 |
| revision6 validator executable | 73d9d314873e57dac414a76e8838178d3d10819f12086445633f3501f84819bc |
| finite component executable | 6a91a6dfbb39491d984c2e0c095e64f33b3c7d9950e7235084c86d4efa239194 |

candidate-identity.json, marked read-only, records 89 source/dependency inputs, 17 generated build/configuration files, binary sizes/hashes, fixed parameters and profile/build ID.
Production targets have no ANALYZER_TESTING definition. No production test seam was added.
Release Windows x64 build; production DLL uses /MT; host uses the existing normal core.
All frozen inputs, configurations and binaries matched after the failed session.
A read-only frozen-input-snapshot preserves all 111 unique source/build/binary inputs, including the exact failed candidate binaries; frozen-input-snapshot.json records every copied hash.
No source edit, rebuild, timing change or fixture change occurred after freeze.

This is a frozen source/build identity, not a new Git commit tree.
Actual repository HEAD remains the WP-A checkpoint.

## 4. Changed files

Tracked changes relative to checkpoint:
- CMakeLists.txt
- src/main.cpp

New M1 source/build files:
- cmake/M1.cmake
- src/m1_wire.h
- src/m1_instrumentation.cpp
- src/m1_instrumentation.def
- src/m1_run.h
- src/m1_run_cli.cpp
- src/m1_run.cpp
- tests/m1_oracle_fixture.cpp
- tests/m1_component_tests.cpp
- tools/PrepareM1Build.py
- tools/SealM1Dll.py
- tools/RunM1Candidate.py

Dependency source: the 18 fixed files under third_party/detours.
New task evidence: wp-b-evidence/candidate0/.
This report is new; the preexisting WP_B_M1_REPORT.md was preserved.

WP-A revision6 contract/model/validator/schema, acceptance mapping and old s:/r: mechanisms were not changed.
No other behavioral API, architecture, Registry, attach, child propagation, caller or Frida implementation was added.

## 5. Candidate history

Candidate 0 formed: YES.
Pre-freeze builds completed; three finite component groups passed 40 assertions.
Four no-launch CLI checks passed.
A final pre-freeze rebuild added raw ResumeThread-count progress evidence; final component checks again passed.
No instrumented development target was run before formal freeze.

Formal group started: YES, exactly one group.
Formal sessions executed: 1.
Session 1: FAIL.
Sessions 2-5: NOT_RUN because the first failure stopped the group.
Candidate 0 may not be retried or restarted.

Fix Round 1: NOT_RUN.
Fix Round 2: NOT_RUN.
Fix budget used: 0.

## 6. Launch/helper proof

Production code passes one one-shot callback to DetourCreateProcessWithDllExW.
Its admission predicate allows only the first matching root request and rejects later requests before CreateProcessW.
It duplicates process/thread handles before callback return.

The shared production admission predicate's second/helper-request rejection passed a finite no-launch component test.
This is component proof only: no actual Detours helper request was triggered.

Real suspended launch: NOT_RUN.
Raw ResumeThread previous count: NOT_RUN.
Actual callback/retained handle ownership: NOT_RUN.
The DLL preflight exception occurred before the Detours call.
No ordinary-launch fallback, helper launch or alternate backend was executed.

## 7. READY/identity proof

DLL READY: NOT_RUN.
Retained process creation/image/x64 identity: NOT_RUN.
Behavioral session nonce: not allocated.
The independent named GO/END events created by the harness are not a behavioral READY/session identity and are not reported as such.
Observer snapshot: NOT_RUN.

## 8. Transport/counter proof

Build/component proof:
- Slot size 96 bytes.
- Shared struct fits the fixed 64 KiB mapping.
- Interlocked counters are aligned.
- Recording gate and inflight bookkeeping.
- Sequence allocation only on successful queue insertion.
- Invalid creation/nonce/API ID/slot length rejected.
- Queue full and lock contention increment known-loss counters without sequence allocation.

Actual target shared mapping, callbacks, produced/consumed/retained counters: NOT_RUN.
No lossless runtime result is claimed.

Frozen configuration remains 64 KiB, 256 slots, 1024 retained events, 8 MiB additions, 16 KiB terminal reserve, READY 5s, default window 1s/max10s, drain500ms, natural grace1s, termination confirmation2s.

## 9. Independent oracle facts

Fixture called GetLocalTime: NOT_RUN.
Fixture returned from GetLocalTime: NOT_RUN.
Analyzer observed GetLocalTime entry: NOT_RUN.
LastError preservation at the real API: NOT_RUN.
No oracle log was created, and no API entry Evidence exists.

## 10. Evidence/ref/report/validator proof

No process identity Evidence or API Evidence was produced.
No event/ref chain was created.
No runtime report was exported.
stdout.json is zero bytes; report.json does not exist.
revision6 runtime report validator PASS: NOT_RUN.

The frozen validator rejected the producer's invalid early-failure DTO, emitting "Attempted collection descriptor".
The final CLI exit was 5. No valid report was delivered.
No fake Detours success or synthesized runtime acceptance was substituted.

## 11. Lifecycle/cleanup proof

Static analysis and M1 preflight began.
DLL admission failed before mapping creation, suspended launch, payload, resume, READY, Observer or OPEN.
The raw producer cleanup progress reported resourcesReleased=true, targetExited=false and status=failed.
There was no target root to exit; this progress is not a confirmed complete runtime cleanup/window.
The subsequent report projection failed and the Analyzer host exited with code5.

CLOSE, recording quiescence, drain, target natural/controlled exit, retained root signal and successful full-session cleanup: NOT_RUN.

## 12. Formal five-session record

Every row belongs to Candidate ID 0d0268485b3404a0955a938a3fd8e984181c566c2cbe072c9f104b0bd898c34c.

| Session | Session/nonce | PID/creation | Event sequence | Fixture called | Fixture returned | Analyzer observed | Loss | Cleanup | Runtime report hash | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | NONE, preflight failure | NONE | NONE | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | no root; resourcesReleased=true progress only | NONE, no report | FAIL |
| 2 | NONE | NONE | NONE | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NONE | NOT_RUN |
| 3 | NONE | NONE | NONE | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NONE | NOT_RUN |
| 4 | NONE | NONE | NONE | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NONE | NOT_RUN |
| 5 | NONE | NONE | NONE | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NONE | NOT_RUN |

The group marker, fixed invocation, raw stderr/stdout, first result and formal-group-result.json are preserved.
No failed session was discarded or renumbered.

## 13. First failure and attribution

First failed session: 1.
Actual Analyzer exit: 5.

Primary failure:
src/m1_run.cpp:50 constructs File(instrumentationPath()) for a .dll.
Existing src/core.cpp:76 deliberately rejects input extensions other than .exe.
Raw stderr:
code INPUT_TYPE; message "Expected .exe extension"; nativeError0.

Secondary failure:
The new producer sets status=failed before creating its session/backend descriptor.
After the preflight exception, it projects this attempted failed state with null descriptor fields.
Frozen src/rev6_contract.cpp:73 correctly requires attempted collection descriptors.
Raw terminal stderr:
code INTERNAL_ERROR; message "Attempted collection descriptor".

Attribution: Analyzer integration defect.
The evidence identifies the new launcher/preflight and early-failure projection wiring.
It does not establish a Detours defect, race, timing issue or backend feasibility failure.
No requirement to alter the frozen contract or old EXE admission/Evidence algorithms has been established.

failure-attribution.json preserves the conclusion separately from the original session result's pending UNKNOWN label.
Raw failure records were not rewritten.

Fix Round 1 meets the attributable-integration condition for supervisor consideration.
It has NOT been authorized or executed in this turn.
Any future fix needs fresh supervision and a new candidate identity.
Candidate 0's group remains closed.
A bounded possible repair topic is instrumentation-asset preflight and its early-failure DTO; no repair was implemented.

## 14. Finite loss/incomplete result

Finite component queue-full/contention counter case: PASS.
It invokes the production recorder on a synthetic in-memory Shared object without calling or intercepting GetLocalTime.
This proves the finite counter path only, not target instrumentation or runtime lossless transport.

Real-session loss/incomplete report, zero-event trustworthy window, preserved positive prefix and false-negative rejection: NOT_RUN.
No post-failure runtime test or campaign was executed.
WP-A's historical contract PASS was not promoted to M1 runtime acceptance.

## 15. Retained root residue

Target roots created by this candidate: 0.
The exact failure is before the launch call; no launch progress, target PID, retained root handle or oracle log exists.
No target was terminated by this task.
The Analyzer host completed with code5.
No claim is made about unrelated processes; none was enumerated or terminated for cleanup.
Actual retained-root cleanup acceptance remains NOT_RUN.

## 16. Acceptance state

V0.4_ACCEPTANCE_MAPPING.json remains byte-identical to the checkpoint.
A01-A15 remain NOT_RUN as full named acceptance items.
No item was promoted to PASS from component/build evidence.
The failed candidate preflight/report path implicates future A07/A08 subrequirements; its failure is preserved separately.
A15 ordinary supported x64 EXE: NOT_RUN.
No commercial, other-API, other-architecture or historical campaign work ran.

## 17. Current supervised state

WP-A = PASS.
WP-A checkpoint = PASS.
WP-B/M1 = FAIL.
Candidate 0 = FAIL, formal session1, before instrumented target creation.
Fix Round 1 = NOT_RUN.
Fix Round 2 = NOT_RUN.
Fix budget used = 0.
Detours feasibility = UNKNOWN.
A01-A15 = NOT_RUN.
WP-C = NOT_RUN.
Other three approved APIs = NOT_RUN.
WP-D = NOT_RUN.
A15 = NOT_RUN.
V0.4 = NOT COMPLETE.

The frozen WP-A contract and five prerequisite records were preserved.
All mutating task commands targeted the independent V0.4 repository.
Original V0.3 source/package/schema/contracts/evidence/Git history were not written.
The original read-only CMake executable was used with all build outputs in V0.4.
No V0.3 full audit or historical recertification was rerun.

## 18. Commit/push and STOP

M1 commit: NONE. Source/evidence remain local and uncommitted.
Actual HEAD: 73a583d184d1e34a313bd5f5edc681e06f17fa81.
Branch: codex/v04-wpb-m1.
Staged: EMPTY.
Tracked dirty: CMakeLists.txt, src/main.cpp.
New M1 source/vendor/evidence/report files remain untracked; build outputs remain under the existing ignored build root.
Push: NONE.
No amend/rebase/reset/restore/clean/stash was performed.

Candidate 0 failed; evidence saved and classified.
STOP. No automatic Fix Round 1 and no entry into WP-C.
