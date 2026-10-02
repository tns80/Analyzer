# N9 activeUntil minimum contract clarification — user approved 2026-10-03

The human user explicitly approved applying the current proposed.diff from
review checkpoint512dea5 (SHA256 eff7008250031d1a771c5518ade7a36ee2cfe295d3e66eed1b3d34b2f5856612).
The current message fixes the complete interpretation:

1. ApiBinding.windows[].activeUntil remains REQUIRED, UTC|null.
2. Null implies complete=false; complete=true requires a real legal UTC close.
3. No reverse implication: real UTC+complete=false is accepted for gaps/loss/
   early stop. A real closing fact can coexist with incomplete coverage.
4. Null means no reliable coverage closing fact. Do not synthesize it from
   stop command, stopRequested, finalization, session.completedAt,
   recordingEndedAt, JSON export/write or current system time.
5. Cleanup status and coverage close are independent. Neither one guesses the
   other's complete/unconfirmed/null state.
6. Any applicable incomplete/unknown-end window prevents promoting its
   binding/target/session to full success or not_observed_in_window; use the
   existing status policy.
7. Validator rejects missing key, empty/unknown/invalid UTC text or synthetic
   end. TR039 A–E accept/reject expectations and TR038 complete/loss/cleanup
   conditions must be explicit.
8. No schemaVersion1/revision4, TraceEvent, stable registration, backend/native,
   N8 evidence/status, N5 amendment or frozen-threshold change. This is not
   revision5 or an N8 amendment. Implementation Spec semantics already fit.

Authorized sequence: apply clarification, update contract/validator acceptance,
contract consistency review, checkpoint/push; then N9 implementation after
confirming no other ambiguity. No N8 reopening or real attach for this stage.
Product validator tests are NOT_RUN; documentation consistency is a separate
level and must never be called product acceptance.
