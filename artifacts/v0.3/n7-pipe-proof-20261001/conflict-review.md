# N7 requirement/backend/runtime conflict review — bounded STOP

2026-10-01, effective V03-S1.2 + N5-AMEND-A/B-20260930. **N7 NOT COMPLETE; N8+ NOT_STARTED; completeTR028RepairCandidate = NO.** Historical TR-028 FAIL x2 and N5 legacy system-UCRT BLOCKED/historical FAIL are unchanged. No additional target attach, diagnostic, smoke or 18-candidate retry occurred.

The preceding dirty recovery was reviewed and preserved in checkpoint `22e6a792042140a91917bbac09e8959c2a6e9dd8`, pushed with actual remote SHA verification and a clean tree before this offline work. Its title explicitly says N7 PARTIAL / TR-028 FAIL retained / INTERNAL diagnostic consumed / N8 NOT STARTED.

## Required behavior and observed conflict

TR-028 requires independent frozen C, stable root-first prefix16/no refill and honest targets/excluded/recording outcomes. Current recovery also requires ready/barrier, unchanged2s attempt/10s preparing/absolute3s cleanup, confirmed cleanup and target survival. Single worker, pinned local backend, per-target ownership/lease, registration ACK, one-frame ACK/order, queue256/512KiB and all safety/schema/freeze boundaries remain mandatory.

**Proved cleanup defect:** actual private transport ACK drain gates later engine notice/control polling. Saved six-target INTERNAL evidence independently shows five closure polls about0.64s apart and quick native unload/detach; sixth not confirmed closed before3s. This is not the cause of the historical five native preparation failures.

**Shared actual-path focused proof:** final `run-05/manifest.json` has9/9 expected-mechanism/negative tests PASS, not N7 acceptance PASS. The test includes the actual `trace_worker.cpp` frame/pump/envelope/ACK/Job/watchdog code, instantiating it at compile time with a raw callable workload. The counterpart uses actual `workerclient::Worker` pipes, Job startup, frame validation, absolute stop+3s and ACK. No fake normalized ready/coverage/error/event or terminal notification is injected. Raw packets are explicitly `RAW_PIPE_WORKLOAD_NOT_NORMALIZED` with independent sequence/count checks. Six20-packet groups are equivalent in closure-frame COUNT; their bodies are raw test data, not product coverage payloads. Native operations are our own pinned manager calls, not target unload/detach or a second lifecycle implementation.

| Final run-05 observation | Old / experimental outcome |
|---|---|
| No added ACK delay, same actual pipe/pump | Five native callable operations started/published; polls0/629/1256/1877/2506ms,94/120 raw ACKs before host3s. Cleanup criterion FAIL |
| Added controlled32ms ACK delay | Two operations progressed;38ACKs before3s. Cleanup criterion FAIL |
| TEST_ONLY initiate own operations outside poll gate | Six operations published at16ms, but37/120ACKs by3s. Complete cleanup criterion still FAIL; not adopted into GroupEngine |
| Preparation with120raw frames/controlled ACK delay/own context blocked2300ms | Four native2s cancellables fire; calls return2315ms and results published2331ms, while post-drain control poll is9206ms |
| Same context block with ZERO raw frames/backpressure | Same four native cancellations/returns2345–2346ms and publication2360ms; gate eligible15ms. Thus the forced native cancellation is independent of ACK backpressure |
| Queue/protocol negatives |257th queued packet and >512KiB packet rejected; wrong ACK and duplicate ACK cause PROTOCOL_ERROR; delivered frames ordered and only one outstanding frame observed |

At a controlled32ms minimum per sequential ACK,120frames alone need at least3840ms. Merely starting native operations earlier does not make all required facts/ACKs complete inside3000ms. This is a scoped workload constraint; it does not prove every allowed transport implementation must have that latency. The no-added-delay case actually measured the bottleneck; its speed was not assumed. No Sleep-specific cause or universal Windows timing claim is made.

Own tasks, captured data, refs/timers/context callbacks are joined/released before destruction. Actual pinned manager-close/deinit completion markers and worker natural exit are captured. Failed no-target teardown observation after the budget is explicitly not successful product cleanup within3s; there is no synthetic sessionStopped. Raw-workload packets left unfinished at the deadline are not claimed ACKed/delivered. The experimental variant therefore has no OLD complete-FAIL / NEW complete-PASS proof.

## Preparation/control boundary and unresolved root

Actual native result join/publication (`advancePreparation`) runs outside `mayPollNotices`; notice polling remains gated. Source review shows identity/resolve and initial registration readiness depend on real agent messages processed by poll; delay here can retain a preparation slot and defer ready/record/barrier. Ready/registration ACK dispatch itself is on the incoming-frame branch, ahead of the outgoing notice gate; slot release is still derived from prepared/closed engine state. No extra slot, worker, refill, fake registration or barrier was introduced.

The no-target proof measures the shared gate and task-result progression. It cannot exercise real target identity/resolve/ready/registration/record callbacks without attach, and it does not substitute raw probe packets for those notices. Those exact target callbacks are **NOT_RUN** in this phase; their reachable code was reviewed, not labeled real acceptance PASS.

Crucially, the current2s timer wraps the real native attach/create/load operation, independently of transport poll/ACK. The own pinned-context block reproduces a cancellation mechanism both WITH and WITHOUT ACK load. It does not establish that such a block occurred in the historical five failed targets. Historical attach versus create/load locations and missing native/context timing remain unresolved. Cleanup evidence cannot supply that missing causal link.

## Audit and stop decision

Current fixed default worker rebuilt/hash recorded; seven policy/atomic Job checks PASS. Actual GroupEngine prefix16/skip-before-attach/late-ACK non-revival/cancellation/context-overlap no-target unit PASS. Seven pure no-target CTest regression groups PASS. `offline-audit.json`:377hashed source/binary/provenance inputs PASS; default binary lacks raw probe and INTERNAL markers; fixed19agent/native source/SDK/initialization/policy/contracts/thresholds unchanged. The private product change is only a compile-time pump instantiation seam; default always instantiates the SAME GroupEngine. Experimental scheduling lives only in the standalone TEST_ONLY probe, outside product/dist.

This audit is **not a fresh complete target pre-attach gate**; that gate remains BLOCKED by the unresolved root and absent qualifying repair. No smoke or large acceptance was attempted. First compile/harness-observation failures and prior runs remain preserved; `attempt-history.md` distinguishes them from product failure/acceptance.

**STOP under the user's explicit condition:** current no-target/private-pipe work has not established a causal local explanation and old-FAIL/new-PASS fix for historical preparation/native failure. There is no qualifying bounded TR-028 repair candidate. Do not do a second diagnostic or blind18-candidate retry. This review neither changes S1.2/amendment/contracts/schema/safety/frozen thresholds nor declares the pinned backend universally incompatible.

Minimum recovery condition: a separately reviewed, concrete bounded route to establish the missing preparation/native mechanism from additional authorized evidence or an actual shared-path reproduction, followed by qualifying before/after proof. Until that exists, keep N7 partial and the current mandatory FAIL visible. No relaxed timeout/queue, dropped/batched facts, native initialization change, extra worker/refill or unapproved target operation is selected as a remedy.
