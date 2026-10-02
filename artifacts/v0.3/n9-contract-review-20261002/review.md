# N9 bounded contract-expression review — activeUntil

N8 COMPLETE checkpoint9320d99255e6bf50adf9aa4c968ccfb3f8c3fb01 is pushed;
local/origin/remote equality and clean worktree were verified before entering
N9. N7 remains sealed. N9 serializer/validator/CLI implementation NOT_STARTED;
affected N9 route is BLOCKED pending this concrete contract clarification.

## Exact disk conflict/ambiguity

REPORT_CONTRACT.md normative revision4 section incorporates S1.2 proposal
sections1–9 and11 as frozen types. Proposal section5 line117 declares
`windows={activeFrom:UTC,activeUntil:UTC,...,complete:boolean}[]`; it explicitly
allows null for sequenceFirst/Last, but does not say activeUntil is nullable.
Other nullable UTC fields in section4 explicitly say UTC or null.

S1.2 implementation specification line77 requires partial/unconfirmed handling
without fabricated normal closure; line149 requires retaining facts after the
absolute3s cleanup deadline, without asserting full unload. The existing
CoverageWindow activeUntil is optional (trace_backend.h:81). Existing
SessionModel::finish terminates an unclosed binding as partial while retaining
its absent activeUntil (trace_model.cpp:293 onward). The existing group host
diagnostic snapshot serializes that unknown end as null (trace_group_host.h:249).

Current accepted N8 final focused07 case explicitly checks absent activeUntil
after partial/unconfirmed finish (trace_n8_closure_tests.cpp:183), retains one
accepted event and uses the real existing model. Its source/binary manifest,
5-case log/2665 assertions and partial-producer.json are actual TEST_SEAM
evidence, not an already-executed N9 revision4 report. Exact source/evidence
hashes are in input-state.json.

The question is the public revision4 serializer/schema/validator type. A
non-null UTC-only validator cannot represent this mandatory existing unknown
end without inventing a timestamp, dropping the retained window/facts or
rejecting the legal partial result. The general null convention does not
explicitly declare this field nullable. No wider interpretation is silently
applied. This does not invalidate N8 accepted model/producer/transport proofs;
they did not claim public N9 schema execution.

## Minimal proposed clarification, not applied

The proposed.diff changes only the existing ApiBinding.windows.activeUntil
type to UTC or null and states its existing failure semantics:

- Null means reliable coverage close was not obtained; complete is false.
- A complete window requires its real activeUntil; null cannot yield a
  complete binding/target/session or not_observed_in_window finding.
- Cleanup status remains the actual worker/backend observation independently.
- Export/finalization/stop-command times cannot stand in for an unknown close.

No new field, schemaVersion/revision, normalized model, runtime interface,
backend/init, timeout/queue/threshold, Job/privilege/ACL change is proposed.
S1.2 name and revision4 remain; this is one explicit normative type
clarification. REPORT_CONTRACT's normative reference already points to the
type table; its reference structure need not change. No amendment is applied
until a human decision. If an alternative representation is desired, it must
still retain all accepted facts and express the unknown end honestly.

## Required focused proof after a decision

N9's shared schema/C++/PowerShell validator must accept a true closed complete
window with real UTC end, including zero events; accept an unknown-end
partial/unconfirmed result retaining prior facts/raw/generation/receivedAt;
and reject complete/null-end, invented successful cleanup, wrong ID or
generation, and not_observed_in_window on incomplete coverage. These tests
are NOT_RUN. Existing N8 focused/model evidence is input, not these N9 PASSes.

## Preservation and recovery

No product/test/tool/CMake/contract/spec source changed. No build/test/attach
or sealed N7/TR031/TR037 replay. N8 final consistency and all historical
FAIL/UNKNOWN/system-UCRT gaps remain unchanged. N9 other mandatory TRs are
NOT_RUN, not PASS. Stop only the affected N9 serialization/validation route.
Next exact action is an explicit decision on proposed.diff; after approval,
apply only that clarified type and implement N9 on the existing SessionModel,
aggregation/identity/status policy. Do not fabricate or close windows to avoid
this question.
