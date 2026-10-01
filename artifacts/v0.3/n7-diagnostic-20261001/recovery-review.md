# N7 resumed fixes and one bounded diagnostic — 2026-10-01

**N7 NOT COMPLETE; N8+ NOT_STARTED.** Recovery base `537110f97410ef08ef8375606ac8eb6dffa7d0bc`, branch `v0.3-s1.2`, remains HEAD/origin. Current N7 source/evidence is uncommitted and preserved. Original TR-028 FAIL, first recovery TR-028 FAIL and N5 legacy system-UCRT BLOCKED/historical FAIL remain unchanged. No new completion checkpoint, additional diagnostic or 18-candidate acceptance is represented here.

## Restored worktree / Job boundary

First checks were git status, diff --stat, full tracked diff and log. Three host fixes were already on disk; initial-barrier helper/diagnostic assets were untracked. Barrier edge cases, native unit capture lifetime and atomic own-test-worker startup still required verification. No reset/restore/clean or overwrite of unknown changes.

The rejected Job-check move was never applied. `trace_worker.cpp` retains the early INTERNAL Job check before the sink and existing every-frame checks. The safe test-only fix starts the exact own worker suspended, duplicates its newly-created thread handle, assigns/verifies its own kill-on-close Job, then resumes (previous suspend count1). Exactly two pipe handles inherited. No target thread acquired/suspended/resumed; no safety check bypassed.

## Local fixes and executed validation

| Item | Actual behavior/evidence | Result |
|---|---|---|
| Duration epoch | Accepted initial resolved bindings of eligible ready targets must all form real opening windows; command receipt is not the epoch | focused PASS; diagnostic last initial window to stop5002ms for5s duration |
| Cleanup deadline | First stop freezes steady-clock stop+3000ms; later frames/errors/stop calls and already-started receive cannot renew it; exit wait uses remaining time | focused PASS; diagnostic enforces this deadline |
| Failure reporting | Actual driver message/typed failure retained; absent terminal complete cleanup independently CLEANUP_UNCONFIRMED | focused PASS; diagnostic records actual absolute-deadline failure |
| Initial barrier | SAME bookkeeping after SessionModel registration/coverage acceptance; all resolved initial IDs required, dynamic/unknown IDs do not count, duplicate opening remains PROTOCOL_ERROR and cannot reset epoch, unavailable-only cannot create coverage/start | preparation10cases/52assertions and normalized20cases/390assertions PASS |
| Native cancellation/ownership overlap | SAME OwnedPreparationTask/pinned own context, four preparation-like operations plus cleanup; cancellation fires but sync return requires dispatcher release; captures/native refs/callbacks/timers outlive join | no-target TEST_SEAM PASS; not natural historical-stall reproduction |
| Affected regressions | Current actual CTest XML/log,12groups including normalized/core/runtime/bring-up/caller/aggregate/identity-related/contract checks |12/12 PASS |
| Current default/INTERNAL | Separate manifests/imports; same fixed19-export agent; default marker/sink/wrapper absent; same7no-target policy cases per variant verify Job-before-resume | PASS |
| Incremental/pre-attach gate |325inputs;172immutable historical provenance records reused; one intentionally affected non-native policy TEST SCRIPT explicitly superseded/retested; worker/builder use current manifests | PASS for ONE_INTERNAL_DIAGNOSTIC_ONLY; acceptance NOT_RUN |

Actual evidence: `resumed-barrier-focused.log`, `resumed-normalized.log`, `unit-overlap-resumed/manifest.json` and `result.log`, `ctest-results-resumed.xml`, `ctest-resumed.log`, `worker-default/no-target.json`, `worker-internal/no-target.json`, `diagnostic-gate.json`. Original stale test-script hash gate FAIL remains `diagnostic-gate-initial-fail.json`.

These are independent confirmed local defects, not claimed causes/cures of the historical TR-028 native stall. Original failed snapshots were not rewritten.

## One authorized INTERNAL diagnostic — not acceptance

Exclusive `diagnostic-attempt.json` ledger created once. Six selected x64 identities from independent owned tree oracle, eight physical owned nodes including excluded parent/sibling. One worker, same pinned local backend/per-target engines, four slots, frozen prefix/no refill, unchanged2s/10s/3s and queues. No second diagnostic.

Raw diagnostic driver **FAIL / cleanup unconfirmed**; acceptance and TR-028 **NOT_RUN**. This does not clear historical FAIL.

- Six actual attach attempts, ready notices, processed ready ACKs, record dispatch returns and agent recording callbacks.
-114real initial windows (6x19), six real GetLocalTime events. Independent fixture calls/LastError/function recorded; all8actual OS natural exits0.
- All six attach/create/load returned: maxima64/3/2ms. No explicit/timer cancellation marker. Historical five native preparation failures not reproduced.
- Five agent_closed control messages polled at stop offsets15/647/1284/1927/2545ms; unload/detach then returned in0–3ms combined. No blocking native call observed in these captured phases.
- SAME source polls one target only after outgoing closure facts are ACK-drained (`mayPollNotices`: no unacked/no queued). Each closed target enqueues19coverage-close notices plus loss. Closing ACK spacing median32ms, approximately0.64s delay before next target poll. Sixth target not observed polled closed before absolute3s.
- Snapshot retains90actual closes,24still-open windows,4delivered loss notices and no global sessionStopped. All1062progress ordinals contiguous/below4096cap. Last marker worker ACK/frame_received at about stop+2982ms; worker observation STILL_ACTIVE/259 at failed snapshot.
- No manager-close/deinit marker. Source only reaches shared close after all engines close; marker absence is not proof either API hung. Generic callback labeling cannot prove the sixth closed callback's arrival time.

**Direct finding:** this capture shows control progression delayed behind closure-notice ACK drain. It does not identify the historical native cancellation/main-context stall. No complete effective TR-028 repair candidate or focused repair-before-FAIL/after-PASS proof exists yet.

Detailed timeline/raw SHA256: `diagnostic-analysis.json`. Raw files: `internal-six-x64/native-progress.jsonl`, `session/wire.jsonl`, `session/result.json`, `diagnostic-result.json`. Post-run read-only inventory found no own worker/fixture/group-host processes and no analyzer-n7 pipe. Own Job reclamation is not confirmed backend cleanup or proof of clean target unload.

## Current identities / retained boundaries

- INTERNAL worker SHA256 `5e53fbfe4b18bf613a931f509ae017d56bef28e00b3ba2eebc6f262aee2c9671`.
- Group host SHA256 `8cd8f70cec231ca8ab82680d2fb1f7617ff760c719f8c3c644e5a70ddc00db46`.
- Owned x64 fixture SHA256 `08c9c87a6623d4ca966d31572f3473638dac6e4b66526ab58148c83f734434d9`.
- Used gate SHA256 `3c0009b06ec1200d2e3259cda4919c168150d7f574ddca69f9c9ae1b427dd54f`.

Default worker identity: `worker-default/worker-build.json`; both variants retain separate imports/dependencies/provenance. Old smoke/safety/performance not assigned to new binaries. INTERNAL overhead explicit; no performance acceptance inference.

V03-S1.2+N5-AMEND-A/B-20260930, schema/report contract, native Frida/GLib initialization, source/SDK/policy, privileges and threshold ID V03-S1.2-N4-20260929-01 unchanged. Freeze hash `ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2` unchanged. No arbitrary DLL/script/address/profile input, extra worker/refill/synthetic notice/ready, elevation/UAC/SeDebugPrivilege/ACL changes, target launcher/kill/suspension/protection bypass, business/return/timezone/time/TZ/environment/registry changes.

## Exact next offline action

Preserve this tree/evidence. Design a no-target focused test using actual private pipe/pump and existing backpressure predicate to causally measure ACK drain versus control progression; raw transport test data must not be fake normalized ready/notices. Establish actual shared-path old FAIL/new PASS before adopting a bounded scheduling candidate. No batching/dropping facts, queue/C/prefix/one-frame ACK choice/budget change, extra worker or ownership/cancellation/cleanup weakening. Do not infer32ms solely from Sleep; causal transport measurement is still required.

Historical five-target native cancellation root and sixth closed-callback arrival remain unknown. One-session diagnostic authorization is consumed; no additional attach/18-candidate retry/N8 here. No requirement relaxation/backend conflict is selected to explain away failure. Current hashes, dirty inventory, unchanged-history checks and evidence inventory are in `recovery-state.json`.
