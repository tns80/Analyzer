# N9 PARTIAL — fixture provisioning/regression recovery

2026-10-03; base23c326b. N7/N8 sealed. N9 NOT_COMPLETE; N10+ NOT_STARTED.

The existing fixture-project recipe and native.cpp/metadata.rc/fixed.rc match
sealed9320d99 Git blobs byte for byte. The fixed MSVC14.44.35207/SDK10.0.26100.0
toolchain was verified against unchanged toolchain policy and gate09 hashes;
cl19.44.35229.0, link14.44.35229.0 and CMake4.4.3. No old executable was selected.

Formal BuildN9 workflow now provisions only the four existing required targets
in x64/x86 Release. It invokes the existing recipe with explicit target names,
CALLER/TREE variants OFF, exact generator/toolset/SDK and no fallback/search.
Manifest records source/tool/compile/link/resource hashes, generated project and
actual CL/link/RC input logs, PE machine/imports, independent Windows version
query fields, declared/actual definitions and deterministic output paths.
tests.cpp path/existence/version/budget/scoring assertions are unchanged by
this recovery. No product/native/worker/model/policy/schema/budget change.

Fresh root build/v0.3/n9-fixture-recovery-20261003-01 had neither fixture directory
before workflow. Build04 generated8 fixtures plus manifest, independent
preflight PASS and current Analyzer/tests. Evidence:
build-04/fixture-provision-proof-01/{result,manifest,preflight,hashes}.json and
build.log/preflight.log. provision reuse proof PASS11 cases; actual same-root
reuse did not rebuild/replace assets. Wrong hash/machine/source/version/path,
missing file/row and unknown fallback source were rejected by shared preflight
TEST_SEAM inputs; actual binary bytes stayed unchanged.

RunN9Regressions now performs source/binary/fixture-manifest preflight before
CORE. Failure becomes REGRESSION_PRECONDITION_FAILED with no product tests
executed; this rule is prospective and does not rewrite old results.

NEW affected-regression02 PASS9/9: CORE, RUNTIME-UNIT, normalized, identity,
selection, preparation/deadlines, wire, interface types, actual private pipe.
All current binary/source/toolchain/fixture refs are recorded. Runtime includes
full Observer/API/retry persistence and held natural-exit observation. Prior
affected-regression01 FAIL remains unchanged, with its stop-review and recovery
state. fixture-layout blocker CLOSED only under this new current proof.

An initial regression02 command was not executed because automatic approval
stream disconnected. It is COMMAND_NOT_EXECUTED/APPROVAL_INFRA_FAILURE; the same
authorized command then executed. It is not a regression/audit/gate FAIL.

N9 report/CLI component evidence remains component-level. Whole TR038/039 and
N9 completion are not assigned. Pending48MiB prospective report-admission
closure stays IN_PROGRESS, separate from this harness recovery. Next after
PARTIAL checkpoint/push is bounded admission design/proof; then affected focused,
compatibility/source/binary audits and fresh N9 COMPLETE gate. No gate/attach
has been executed here. All historical N5/N7/N8 failures/gaps remain retained.
