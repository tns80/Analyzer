# N8 PARTIAL — TR031 TEST_ONLY stopping handshake recovery complete

Recovery base d5f0a3c, v0.3-s1.2. N7 sealed COMPLETE; N8 NOT_COMPLETE; N9 NOT_STARTED.
Current basis V03-S1.2 + N5-AMEND-A/B-20260930 unchanged.

## Minimal control change and proof

Controller still emits prepared for preparation settlement. Actual model.stopping
now calls existing group.run immediately to drive pending stop/frame/ACK/cleanup,
without waiting for or sending record. Closed skips the adapter. Normal/child-only
settlement retains original wait(record), group.record, group.run. No product/
worker/native/Frida init/2s/10s/absolute3s/queue/Job/schema/fixture ABI changes.
Controller EOF is an explicit missing-required-control error; existing own10s
command observation is unchanged, with no extra ad-hoc timeout.

RootStopHandshake is only a TEST_ONLY private milestone consumer, not a second
product target/binding/event model. stopRequested(parent_exit) followed by optional
prepared stays pending. Duplicate/late prepared cannot revive terminal or send
record. Only the actual detached/terminal and final snapshot complete the oracle.
C++ actual shared adapter/control-pipe proves old missing record FAIL/new stopping
drain PASS on the same pipe. Existing SessionModel.requestStop/finish proves
unconfirmed terminal/root PROCESS_EXITED without fabricated notices/windows/events.
Python focused eight A-H cases explicitly remain TEST_SEAM, not REAL_OS evidence.
Normal/child-only branch, maxEvents4 and raw protocol ownership are unchanged.

Controller03 build/self-test PASS with exact compiler/source/link/binary manifest.
Focused8/8, independent oracle10/10, unattached exit-oracle3/3, isolation15/15 PASS.
Adjacent actual CTest7/7 PASS; unchanged prior14/native09/pump06 stay on exact
inputs. Stage09 PASS366, fresh COMPLETE gate06 PASS642, gate07 PASS665.
Default/probe worker assets remain default08/probe08; no unnecessary native rebuild.

## Current TR031 REAL_OS matrix PASS10/10

Both architectures pass: root-before-prepare, root-recording-exit,
child-before-prepare, child-recording-exit, child-prepared-exit.

Root-before-prepare sends only prepare, accepts real parent_exit/optional prepared
then detached, never record/ready/window/event; legal final failed partitionC3,
root PROCESS_EXITED, no native attach authorized on skipped identity ACK.
Root recording exit stops group and retains actual accepted prefix. Child before
attempt is honestly excluded CHILD_DISAPPEARED under existing model; attempted
prepared exit is failed/PROCESS_EXITED; recording exit is partial/PROCESS_EXITED.
Surviving root/child targets remain recorded without root-stop reason contamination,
with actual calls continuing after child exit. All sessions retain complete/disjoint
actual partitions and unique attempt ledgers, no reattach/refill/fabricated facts.
All10 cleanup confirmed/worker0, controller held exit0/readers EOF-join-close, and
all50 owned held-target observations confirm OS exit0 with business/heartbeat data.
Actual cleanup reasonCode is retained even where generic backend closure text
appears; root classification remains PROCESS_EXITED and is never rewritten.

All exact result/wire/session/gate/worker/controller/fixture hashes, source levels
and independent calls are in acceptance-mapping.json. This is current TR031
acceptance, not an assignment of all remaining N8 TRs or historical failure PASS.
Original root-before-prepare-x64-01 FAIL/gate05 and prior small-maxFAIL remain
byte-identical to d5f0a3c. No historical native stall repair is claimed.

## Evidence output collision handled without losing either run

The seven-case CTest invocation selected a new JUnit output, but its configured
wire-pipe command still targeted regression09. Eleven known raw output files were
written. This was an orchestration isolation mistake, not a runtime semantic change.
Full current raw outputs were preserved in focused-01/affected-wire-pipe-actual;
exact checkpoint copies are in focused-01/historical-wire-pipe-original.
Only these11 fully identified this-turn writes were repaired at their original
historical paths; byte identity to d5f0a3c is verified. No unknown dirty work,
reset/restore/clean or raw evidence rewriting was used to discard results.
output-collision-review.json records both versions/hashes and cause. Gate07 binds
both archives and current actual regression evidence. Future regression execution
must choose the test command's explicit new output, not assume JUnit redirects it.

## Resume scope

TR031 recovery is complete within N8. N8 is still PARTIAL until all mapped
mandatory TR005/TR029..037/TR047 evidence closes on exact current assets. Next
assemble that mapping and execute genuinely outstanding N8 failure/resource
cells. Do not reopen sealed N7 or repeat TR037 REAL_OS absent affected code.
Historical regression07 partialx2/UNKNOWN, compiler failures, TR028 FAILx2,
native stalls, original ACK defect and N5 legacy UCRT BLOCKED/FAIL remain.
N9 remains NOT_STARTED.
