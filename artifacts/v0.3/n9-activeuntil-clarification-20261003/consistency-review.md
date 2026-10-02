# N9 contract consistency review — 2026-10-03

Scope: user-approved revision4 activeUntil clarification, before product N9
implementation. Original proposed.diff/hash and review checkpoint512dea5
remain unchanged. Applied diff plus the current user's full interpretation are
recorded separately; no revision5 or N8 amendment.

## Required one-way semantics

The public key remains REQUIRED and accepts UTC|null. Null requires false;
true requires a real legal UTC closing fact. False does not require null.
Real UTC+false is therefore legal. Cleanup status is independent in both
directions. Incomplete/unknown-end applicable coverage cannot produce complete
binding/target/session success or not_observed_in_window. No substitute end
from command/stopRequested/finalization/completedAt/recordingEndedAt/export/
write/current time is allowed.

TR039 A–E and empty/unknown/calendar/non-UTC/synthetic cases are explicit in
the normative table, acceptance document and independent design vectors.
TR038 zero-entry cases cover unknown end, known incomplete end, unconfirmed
cleanup and known/unknown loss. These vectors are TEST_SEAM DESIGN and their
product-validator status remains NOT_RUN. This review does not execute a new
validator, serializer, CLI or native/target test and cannot certify those TRs.

Timestamp shape alone cannot prove its source. N9 producer and semantic
validator must compare to the existing SessionModel closing facts or an
independent test oracle; standalone structural validation must not claim it
authenticated a real close. No additional public provenance field or runtime
input is needed. Equal genuine wall-clock values do not imply fabrication.

## Other approved contract seams checked

- BackendDescriptorId implementation hashes exactly the approved public
  descriptor fields; internal features/hostArchitectures are not serialized
  into the public descriptor or its hash.
- BindingId, eventId, aggregation key/evidenceId, receivedAt and generation
  remain the existing N2–N8 mechanisms. No changes to event/registration types.
- The report consumes existing SessionModel terminal/targets/excluded/windows
  and existing aggregateTrace/rawEventValue. Prior static/Observer facts and
  source unions are preserved; future serializer tests must demonstrate it.
- Existing identity leases/selection preserve C and fixed prefix/no refill;
  public validator references must use those facts plus independent expected C,
  not final arrays as their own oracle. No second identity/state model.
- Public N9 mode/version/metadata and trace exit codes are implementation work,
  not a reason to reinterpret old analyze/observe revision3 or baseline input.
- Fixed profile, data allowlist, source/policy/native initialization,2s/10s/
  absolute3s, queue/resource caps, Job and threshold constraints remain fixed.

No other contract ambiguity was identified in the reviewed sections1–9/11 and
the current existing type/ID/model/identity/aggregate/output seams. This is a
bounded consistency conclusion, not proof that unimplemented N9 is correct.
Any later actual mandatory conflict still requires STOP.

## Evidence preservation

N8 COMPLETE9320d99/sealed, all11 accepted TRs and original evidence unchanged.
N7 remains sealed. Old gate09 and its original requirement hashes remain
historical evidence for the N8 checkpoint; the three current normative docs
now have explicitly approved hashes. No old gate/result is rebound in place
or called a new-source gate. N9 must establish new current-source/build/gate
provenance when its product implementation changes.

Historical regression07 partialx2/root UNKNOWN, compilers, TR028 FAILx2/native
stalls, ACK-backpressure defect, old TR031/037 failures, gate FAILs and legacy
system-UCRT BLOCKED/FAIL remain. One approved-diff application attempt was
COMMAND_NOT_EXECUTED/APPROVAL_INFRA_FAILURE; the later retry actually applied
the exact diff. It was not an audit/test/product failure.

Next: consistency-result PASS -> this clarification checkpoint/push/clean-sync
-> begin N9 serializer/validator/report/CLI. No N8 attach/rebuild/matrix replay.
