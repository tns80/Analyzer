# N9 mandatory regression STOP — 2026-10-03

N9 NOT_COMPLETE; N10+ NOT_STARTED. N7/N8 remain COMPLETE/sealed. No N9
target attach, smoke, pre-attach gate or native/backend change has occurred.

Current build03 PASS. focused04 PASS: report9 cases/211 assertions and
window+normalized35/2163. CLI no-attach01 PASS28 cases. Offline schema/C++/
PowerShell validator01 PASS18 cases, including approved A-E and required
malformed-input rejections. These component results do not close N9 whole TRs.

affected-regression01 CORE-REGRESSION FAIL:26 cases passed,3 failed;
1,372,144 successful assertions and5 failed assertions. The driver stopped
after CORE. The remaining8 groups, including Runtime, were NOT_RUN in this run. Historical
logs are retained; no isolated rerun is used to change this FAIL.

Direct offline evidence:

- tests.cpp177 REQUIRE native_tz.exe exists fails.
- tests.cpp194 requires successful fixed_metadata.exe analysis, actual exit3.
- tests.cpp386/388 metadata.exe case gets exit3/not_run/no LIMIT_EXCEEDED.
- Those3 cases derive the fixture root by three parent_path operations on
  analyzer_tests.exe. For build03/Release/analyzer_tests.exe this is
  build/v0.3/n9-20261003, where fixtures-x64/Release and fixtures-x86/Release
  do not exist. build03 built Analyzer/tests but did not populate that layout.

Thus this is a demonstrated regression-harness fixture-layout/precondition
failure. It is not evidence of scoring/PE/runtime/Frida/native/target-safety
regression. It is still a current mandatory regression FAIL; no gate admission
or completion is assigned. No product fix or assertion weakening was applied.

Recovery condition: establish the existing required x64/x86 static/version
fixtures in the expected fresh layout, with exact source/toolchain/binary
provenance (reuse only verified unchanged approved assets, or fixed-source
rebuild). Do not use unknown Analyzer-B outputs or change fixture assertions.
Then a NEW affected-regression run must PASS; original01 FAIL remains retained.
Continue pending N9 JSON-budget/type/identity/report/source audit closure and
fresh COMPLETE gate only after the current regression gate is satisfied.

The separate prospective48MiB report-admission closure remains IN_PROGRESS;
the current final JSON size check is not claimed to prove admission budgeting.
This pending implementation is not labeled PASS/BLOCKED or a new contract.

All earlier N9 compile failure and N5/N7/N8 historical FAIL/UNKNOWN/gaps remain.
