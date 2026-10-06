WP-B/M1 PASS

Fix Round 1 completed on 2026-10-07. One frozen Candidate 1 passed its only formal five-session group. Scope remains Windows x64, one controlled fixture, one root per session, and GetLocalTime entry observation. No additional session, API or milestone was started.

## 1. Candidate 0 preservation

Candidate 0: 0d0268485b3404a0955a938a3fd8e984181c566c2cbe072c9f104b0bd898c34c.
Its report SHA256 remains f533211dcd6d69bfdd172092c621d47aaf8f35219e24a4530bb24f2204c28880.
Its identity, 111-file frozen snapshot, attribution, formal group and raw stdout/stderr were checked before repair.
The complete 144-file Candidate 0/prerequisite history inventory was checked after repair and after the formal group: all hashes unchanged.
Candidate 0 rerun: NO. Its Session 1 remains FAIL. Its group remains permanently closed.
Evidence: candidate0-preservation-before.json and final-protection-and-state.json.

## 2. Fix Round 1

Theme: prelaunch / early-failure path correctness.
The first code mutation created src/m1_instrumentation_asset.h; FIX_ROUND_1_STARTED.json records budget consumed immediately.
Fix budget used: 1/2.

Exact source/support changes relative to the frozen Candidate 0 inputs:
- src/m1_instrumentation_asset.h: fixed-name instrumentation DLL reader with protected local path, retained read-only handle, exact compiled size, full SHA256 and file-identity consistency.
- src/m1_run.cpp: use the dedicated DLL asset instead of EXE-only File; represent pre-session failures with the existing unavailable/pre-attempt DTO; preserve input/internal ExitFacts.
- tools/SealM1Dll.py: generate compiled DLL byte size alongside its SHA256.
- cmake/M1.cmake: wire the finite prelaunch component target.
- tests/m1_prelaunch_tests.cpp: DLL admission and unchanged EXE admission tests.
- tools/CheckM1EarlyFailure.py: actual production CLI missing-DLL prelaunch failure check.
- tools/PrepareM1Build.py: include the new repair/tests/harness in source identity.
- tools/RunM1Candidate1.py: separate Candidate 1 build/evidence paths and consumed budget; unchanged five-session algorithm and parameters.

There is no general asset framework or launcher redesign.
The asset reader admits the existing compiled DLL; the early-failure branch prevents an invalid attempted collection DTO before a real session descriptor exists.
The two changes close the same prelaunch failure path.
No fake nonce, backend instance, identity, READY, window or runtime cleanup is created for pre-attempt failure.

## 3. Frozen contract protection

| Boundary | Changed |
|---|---|
| revision6 contract/model semantics | NO |
| revision6 validator/schema semantics | NO |
| old File EXE-only semantics | NO |
| Detours core/version/library/flags | NO |
| hook/wire/queue/profile/fixture semantics | NO |
| capability list/request matrix/exit priority | NO |
| legacy trace/Registry/Evidence ownership/s:/r: algorithms | NO |
| observation budgets/five-session rules | NO |

Protected source bytes match Candidate 0/WP-A snapshots.
Detours v4.0.1 commit e4bfd6b03e50de46b47abfbd1e46b384f0c5f833 remains pinned.
Upstream: https://github.com/microsoft/Detours.
Vendored source-set SHA256 remains 157e4261f875b2a0f06812fec99b989177cd1139ea4f8f75b9b7ecb0003a2699.
The existing official x64 library was reused without rebuilding or modifying core.
No Frida, other API, architecture, Registry, attach, child propagation or commercial work was added.
The original V0.3 path was not written.

## 4. Directed tests

DLL preflight / old EXE admission: 2 component cases, 13 assertions, all PASS.
- Actual compiled DLL accepted and released.
- Missing DLL rejected truthfully.
- Wrong SHA256 and wrong compiled size rejected.
- EXE input File still accepts fixture EXE and rejects DLL with its original INPUT_TYPE / Expected .exe extension error.

Affected CLI regression only: 1 selected existing case, 14 assertions, PASS.
Unchanged helper/transport tests were not rerun as a campaign; their original component evidence and protected source remain available.

Real production early-failure test: PASS.
A byte-identical production Analyzer copy was placed without its DLL, and invoked against the same fixture file for static input. No target was launched.
Actual result: partial, exit5, internal ExitFacts=true, M1_ASSET_MISSING progress.
session/backend/process/window/loss are null; events/findings empty; cleanup not_run with false confirmation flags.
Behavioral capability is requested but UNAVAILABLE, origin NONE, zero trace Evidence.
Independent frozen revision6 validator: PASS.
Report SHA256: a15c30134334eaea3bc1125dc19f7135795d6fad1e27e19c7dcdd882ab94d30b.
This is prelaunch failure proof, not runtime API acceptance.

The first identity-freeze invocation lacked the Candidate 1 dependency-reuse record and failed before writing a candidate manifest.
Its original freeze.log is retained. The verified pinned dependency reuse record was then saved; freeze-02.log records successful formation.
No source/binary/parameter change or runtime session occurred during that record-only correction.

## 5. Candidate 1 identity

Candidate ID: bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc

Source/build and compiled build ID: d34127a90b5820a38c59e70d6ebc67b1edd260114929c99d599ff40ba3416299

| Artifact | SHA256 |
|---|---|
| build/m1-candidate1/Release/analyzer.exe | 31b928ec20391d4f66f5f88ae7f1f3a01953a4fa1c8a6d362eed0fab40f4d1e0 |
| build/m1-candidate1/Release/analyzer-m1-instrumentation.dll | c975c4f2739a334192cc23124330368a4968e856e77f8bebf07557981a20dc91 |
| build/m1-candidate1/Release/m1_oracle_fixture.exe | 0a23f8254e0962ddf3538a95f992d7d0309ec7855eef8f4ae00073faacb7cc93 |
| build/detours-official/lib.X64/detours.lib | 693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842 |
| build/m1-candidate1/Release/trace_report_validate.exe | 62187181d2b333da56d787ff3129dd865762b9487861b98136f273152cd30331 |
| build/m1-candidate1/Release/m1_component_tests.exe | a32939a9c12ccafafc2b6539d93b6dc39f303b6561a546b0709487b11403e9e4 |

M1 profile: v04-m1-getlocaltime-1; only ID0 GetLocalTime; system_default_requested.
The frozen manifest covers 93 source/dependency inputs, 18 generated configuration files, and the required binaries.
Source, generated configuration, binary and library hashes matched before/after every formal session.
A read-only frozen-input-snapshot preserves 116 unique source/build/binary files.
Fixture source/behavior was not changed; it was rebuilt in the separate Candidate 1 build root.
Detours library hash matches Candidate 0 exactly.
No production ANALYZER_TESTING definition or test seam exists.

## 6. Formal group

Exactly one formal group, exactly five fresh sessions, all PASS.
Every row uses the same complete Candidate ID shown above.
Parameters stayed duration-ms=1000 and max-events=1024. READY5s, drain500ms, natural grace1s and termination confirmation2s remained frozen.
No rebuild, source/config change, timing search, retry, discarded failure or extra sixth session occurred.

| Session | Nonce | PID | Creation ticks (string) | Candidate ID | Sequence | Fixture called | Fixture returned | Analyzer observed | Loss P/C/R; dropped; unknown | Cleanup; exit | Report SHA256 | Result |
|---|---|---:|---|---|---|---|---|---|---|---|---|---|
| 1 | 38843a4d1943aecd0e4c28b64ed5807c | 92924 | 134357775118318432 | bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc | 1 | TRUE | TRUE | TRUE | 1/1/1; 0; false | confirmed; 0 | 5009e907b044b88e566548906a32a160cae967c3434ece8dbfe220ed93353412 | PASS |
| 2 | 9e7a3e5014c582544c57a99e3619a57f | 103708 | 134357775130030111 | bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc | 1 | TRUE | TRUE | TRUE | 1/1/1; 0; false | confirmed; 0 | 3eedd51a9818b86befa6253a100ccad4fa9916caf71473a32815679bf62da203 | PASS |
| 3 | 3e9aa757891cd9ab027032e00d36f383 | 73812 | 134357775141443469 | bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc | 1 | TRUE | TRUE | TRUE | 1/1/1; 0; false | confirmed; 0 | 0e670241c9d0d14c9102421b26f7920d225006b3188b2519f37d7fd40d249852 | PASS |
| 4 | b6be4701d5e89544996fd33b3249f109 | 125108 | 134357775152855577 | bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc | 1 | TRUE | TRUE | TRUE | 1/1/1; 0; false | confirmed; 0 | ced4b4c64ea2e7415305bfcb8644aed031e31ead0129e11fb55a7c66a23280ba | PASS |
| 5 | 4b36d61d80565b354ec3781b65753baa | 54928 | 134357775164126525 | bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc | 1 | TRUE | TRUE | TRUE | 1/1/1; 0; false | confirmed; 0 | e4640a703915bfb5df82340c7d4664af3ffde3026ac5254678cd0c778f30e233 | PASS |

Each session has its own invocation, raw stdout/stderr, oracle.jsonl, report.json, validator.json and result.json.
All five report files equal their single-JSON stdout payloads; target stdout is isolated.
Nonce, PID/creation tuple, event TID/QPC and profile/build ID were cross-checked independently.
All three oracle facts are separate assertions: fixture called, fixture returned, Analyzer observed entry.
Each original GetLocalTime call preserved the fixture's LastError sentinel 0x13579bdf.

## 7. First failure / Fix Round 2

No Candidate 1 formal session failed.
There was no formal failure attribution, timing ambiguity or upstream root-cause claim.
Fix Round 2 = NOT_RUN; no authorization was inferred or consumed.
Candidate 0's integration failure remains historical.
Detours feasibility is PASS only for this pinned x64 single-fixture/GetLocalTime M1 slice; general/commercial compatibility remains UNKNOWN / NOT_CLAIMED.

## 8. Helper/launch proof

All five real DetourCreateProcessWithDllExW launches succeeded.
Each launch reports one callback request, rootWin32Error0, ownershipError0, and independent retained process/thread handles.
ResumeThread's raw previousSuspendCount is 1 in every session; payloadCopied=true.
The one-shot callback/predicate and pinned Detours helper-call path are unchanged.
The protected earlier finite component test proves the production predicate rejects a second/helper request before CreateProcessW.
Actual formal runs needed zero helper requests; no rundll32/helper process was launched.
No forced runtime helper-failure scenario is claimed.
There was no ordinary-launch or alternate-backend fallback.

## 9. READY/identity proof

Every session has actual DLL READY bound to its fresh nonce, PID, creation ticks, fixed profile and build ID.
The DLL validates its self PID/creation/build/profile; the host validates the reply.
Retained process handles verify PID, creation, image path/file identity/hash and x64 architecture.
The real Observer snapshot runs after READY and before OPEN, one cycle; all five runtime snapshot statuses are complete.
Creation identity is serialized as a decimal string and used in p:PID:creationTimeTicks.
No event was admitted on PID alone.

## 10. Transport proof

Anonymous page-file-backed mapping, 64 KiB; 256 fixed 96-byte slots.
All sessions: produced1, consumed1, retained1; droppedKnown0; queueLoss0; contentionLoss0; discardedKnown0; lossUnknown=false.
Each event has sequence1, valid nonce/PID/creation/API ID/slot length/window membership.
The existing multi-producer one-try-lock/inflight algorithm was not changed.
The unchanged finite queue-full/contention component proof remains separate from these lossless runtime sessions.
No queue-capacity/stress/OOM/timing campaign was run.
Serializer/validator retained the 1024-event, 8 MiB additions and 16 KiB terminal limits.

## 11. Evidence/ref/report/validator proof

Every report contains exactly one launch identity t: Evidence plus one distinct API-entry t: Evidence.
Identity: source trace, process_identity_verified, retained_launch_handle_query.
API: source trace, api_entry_observed, function_entry_interception.
Event refs close over process Evidence, session, backend descriptor and window; API ID/profile membership is enforced by the fixed profile and validator.
The backend descriptor binds the pinned version/commit, build ID and actual DLL SHA256.
Existing canonical serialization/SHA mechanisms are used; s:/r: algorithms are untouched.
No behavioral API event is put in Observer.events.
No static score/timezoneSources/timezoneSourceEvidence is rewritten from the call.
All five independent validator invocations exit0 with schemaRevision6 / PASS.
API Evidence proves entry only; it does not claim API success, timezone value or application adoption.

## 12. Lifecycle/cleanup proof

All five progress sequences:
launch -> resumed -> ready -> open -> close -> window_frozen -> root_exit -> cleanup.
Static/preflight precedes launch; one real Observer snapshot precedes OPEN.
GO is released only after actual OPEN. Each event QPC lies between the independent oracle call/return and the recorded window boundaries.
CLOSE, recording inflight0, confirmed quiescence/drain, consistent counters and complete window integrity are recorded.
Quiescence refers to the recording producer segment; independent fixture returned logs prove the actual oracle calls returned.

All five fixtures naturally exit with code0.
terminationRequested=false in every root_exit record.
Both Analyzer's retained root handle and harness's independent retained handle confirm signaled exit for the same PID/creation tuple.
Only then are views/mapping/process/thread/files released; cleanup targetExited=true and resourcesReleased=true.
The controlled-termination branch was not separately forced.
There is no detach/FreeLibrary continuation path or DLL detach flush.

## 13. Retained root residue

Five handled root objects: each independently confirmed signaled, creation identity unchanged, exitCode0.
Live handled-root residue: 0.
No unknown/parent process was terminated.
No extra root-residue campaign or unrelated process sweep was used.

## 14. Acceptance

A01-A15 mapping remains byte-identical to WP-A.
No full final acceptance item is promoted from this bounded M1 proof.
M1 slice proof is PASS; final four-API/packaging/ordinary EXE acceptance is not discharged here.
A15 ordinary supported non-fixture x64 EXE = NOT_RUN.
Commercial compatibility, x86, child propagation, attach, Registry and richer caller/stack work remain unclaimed/deferred.

## 15. Current state

WP-A = PASS.
WP-A checkpoint = PASS.
Candidate 0 = FAIL, preserved and closed.
Fix Round 1 = PASS / completed, budget consumed.
Fix budget used = 1/2.
Candidate 1 = PASS.
Fix Round 2 = NOT_RUN.
Detours feasibility = PASS for the pinned M1 x64 single-fixture/single-API slice only.
General/commercial compatibility = UNKNOWN / NOT_CLAIMED.
WP-B/M1 = PASS.
A01-A15 = NOT_RUN as complete final named acceptance items; no mapping change.
WP-C = NOT_RUN.
Other three approved APIs = NOT_RUN.
WP-D = NOT_RUN.
A15 = NOT_RUN.
V0.4 = NOT COMPLETE.

## 16. Commit/push

M1/Fix Round 1 commit = NONE.
Actual branch = codex/v04-wpb-m1.
Actual HEAD = 73a583d184d1e34a313bd5f5edc681e06f17fa81.
WP-A checkpoint/tree/parent remain intact; no amend/rebase/reset/restore/clean/stash occurred.
Staged = EMPTY; source/evidence remain local and uncommitted.
Tracked dirty CMakeLists.txt/src/main.cpp are inherited Candidate 0 edits; the round's exact input changes are listed in section2.
New M1 sources/vendor/evidence/report are untracked; build outputs are in the separate ignored build root.
Push = NONE. Original V0.3 writes = NO.
No V0.3 full protection audit, historical rerun, WP-C or WP-D work was started.

M1 已完成，等待监督审查；未进入 WP-C。

STOP。
