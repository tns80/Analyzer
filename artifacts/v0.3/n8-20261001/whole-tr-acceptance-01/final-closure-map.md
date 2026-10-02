# Current N8 COMPLETE —2026-10-02

11/11 individually accepted mandatory whole-TR PASS; final closure consistency PASS, no remaining mandatory gap. Current product/assets and gate09/672 hashes unchanged, historical failures retained, N7 sealed, N9 NOT_STARTED. No target attach, native build or product/tool/test source modification in this documentation closure. The accepted pre-check map below is an immutable decision snapshot; package completion is established by [consistency-result.json](consistency-result.json), [final machine map](final-closure-map.json) and [completion.json](completion.json).

---

# Explicit N8 whole-TR clause acceptance —2026-10-02

User individually accepted TR029/030/033/035/036/037/047. Existing005/031/032/034 PASS retained. Formal S1.2/amendment unchanged. N8 completion awaits final consistency; N9 NOT_STARTED. No new attach/build/test/source change.

Prior maps and missing-scene entries remain immutable; this new map preserves each previous entry and records why it is now satisfied. Mixed REAL_OS/TEST_SEAM/audit evidence is never labeled all-REAL_OS. Public N9 CLI/revision4 is NOT_RUN.

| TR | Explicit current decision | Source |
|---|---|---|
| TR-005 | PASS | retained sealed current decision |
| TR-029 | PASS | explicit current human user message |
| TR-030 | PASS | explicit current human user message |
| TR-031 | PASS | retained sealed current decision |
| TR-032 | PASS | retained sealed current decision |
| TR-033 | PASS | explicit current human user message |
| TR-034 | PASS | retained sealed current decision |
| TR-035 | PASS | explicit current human user message |
| TR-036 | PASS | explicit current human user message |
| TR-037 | PASS | explicit current human user message |
| TR-047 | PASS | explicit current human user message |

## TR-005

| TR-005 | V03-N3A,N3B,N8 | policy构建源码/二进制/helper/agent依赖审计，无自动runas/SeDebugPrivilege或目标ACL修改可达路径；真实拒绝权限无UAC，无权限retry；N3A先通过构建审计才可N3B最小fixture；真实拒绝权限在N3B/N8验证，全部未过不得attach真实app |

- Formal clause: Current policy and genuine dual-arch denial
  - [artifacts/v0.3/n8-20261001/complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle. Fresh COMPLETE gate09/672: exact source/native/binary provenance, policy/Job and approved default19/probe20 descriptor/script/header isolation. Admission, not all-REAL_OS acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
  - [artifacts/v0.3/n8-20261001/tr030-denied-x64-01/result.json](../tr030-denied-x64-01/result.json) — REAL_OS, independent owned-fixture oracle. Verified current identity/ticks/path/x64/held lease then actual registered backend ATTACH_DENIED, no retry/UAC/ACL repair; original worker08/host09/fixture exact hashes, business and held exit0. SHA256 `76ea225041a8079ae7c1f36ddeefa510712e560f74ff4427ed8b99c694a4c2a1`.
  - [artifacts/v0.3/n8-20261001/tr030-denied-x86-01/result.json](../tr030-denied-x86-01/result.json) — REAL_OS, independent owned-fixture oracle. Same genuine x64-host/x86-target verified identity/lease and actual denied attempt; unchanged initial owned DACL/business/held exit0. Not substituted by identity query failure. SHA256 `a14b5897de1b6993c21f8dfc30d79be2cdcf35c84dca908a059eb20bda69f625`.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-029

| TR-029 | V03-N8 | invalid PID真实用例：NOT_OBSERVED/trace failed、无假身份/event；无基础事实overall failed |

- Formal clause: Real invalid PID: NOT_OBSERVED/trace failed; no fake identity/event
  - [artifacts/v0.3/n8-20261001/closure-audit-03/invalid-pid/result.json](../closure-audit-03/invalid-pid/result.json) — REAL_OS invalid PID without attach. Exact current host09 command/hash; actual Windows NOT_OBSERVED/nativeError87, empty identity/evidence, no worker/wire/attach. SHA256 `af70cdfbf0899b8085cd85799b8dba79aa2841c585fbf5fefa6dc41004b893fb`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS invalid PID without attach, TEST_SEAM existing failure producer. Actual invalid-PID Observer diagnostics/identity Error kept; no identity/model/ready/window/event fabrication, overall failed with no facts. N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
- Formal clause: No usable old facts -> overall failed
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS invalid PID without attach, TEST_SEAM existing failure producer. Actual invalid-PID Observer diagnostics/identity Error kept; no identity/model/ready/window/event fabrication, overall failed with no facts. N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.

Previous missing scene `A-INVALID-PID-PROVENANCE`: SATISFIED. Actual current host command/binary/native diagnostics now persisted; final no-model error producer has no facts and failed overall. Original invalid-PID record unchanged.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-030

| TR-030 | V03-N8 | REAL_OS拒绝权限+明确TEST_SEAM反例：先成功验证V0.2 identity/creation ticks/path/architecture/lease，host登记目标尝试，实际OS/backend attach被拒绝才预期ATTACH_DENIED；验证无自动提权/UAC/SeDebugPrivilege enable/权限retry/目标ACL修改，已有static/runtime保留、overall partial。身份取得失败只用NOT_OBSERVED/IDENTITY_UNVERIFIED/TARGET_IDENTITY_MISMATCH等实际原因且不调用attach，不能作ATTACH_DENIED唯一oracle；若无真实可验证身份且attach拒绝场景则BLOCKED，不以seam替代REAL_OS |

- Formal clause: Verified identity/lease and host attempt ledger before actual attach denial
  - [artifacts/v0.3/n8-20261001/tr030-denied-x64-01/result.json](../tr030-denied-x64-01/result.json) — REAL_OS, independent owned-fixture oracle. Verified current identity/ticks/path/x64/held lease then actual registered backend ATTACH_DENIED, no retry/UAC/ACL repair; original worker08/host09/fixture exact hashes, business and held exit0. SHA256 `76ea225041a8079ae7c1f36ddeefa510712e560f74ff4427ed8b99c694a4c2a1`.
  - [artifacts/v0.3/n8-20261001/tr030-denied-x86-01/result.json](../tr030-denied-x86-01/result.json) — REAL_OS, independent owned-fixture oracle. Same genuine x64-host/x86-target verified identity/lease and actual denied attempt; unchanged initial owned DACL/business/held exit0. Not substituted by identity query failure. SHA256 `a14b5897de1b6993c21f8dfc30d79be2cdcf35c84dca908a059eb20bda69f625`.
- Formal clause: No elevation/UAC/SeDebugPrivilege/permission retry/target ACL workaround
  - [artifacts/v0.3/n8-20261001/complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle. Fresh COMPLETE gate09/672: exact source/native/binary provenance, policy/Job and approved default19/probe20 descriptor/script/header isolation. Admission, not all-REAL_OS acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
  - [artifacts/v0.3/n8-20261001/tr030-denied-x64-01/result.json](../tr030-denied-x64-01/result.json) — REAL_OS, independent owned-fixture oracle. Verified current identity/ticks/path/x64/held lease then actual registered backend ATTACH_DENIED, no retry/UAC/ACL repair; original worker08/host09/fixture exact hashes, business and held exit0. SHA256 `76ea225041a8079ae7c1f36ddeefa510712e560f74ff4427ed8b99c694a4c2a1`.
  - [artifacts/v0.3/n8-20261001/tr030-denied-x86-01/result.json](../tr030-denied-x86-01/result.json) — REAL_OS, independent owned-fixture oracle. Same genuine x64-host/x86-target verified identity/lease and actual denied attempt; unchanged initial owned DACL/business/held exit0. Not substituted by identity query failure. SHA256 `a14b5897de1b6993c21f8dfc30d79be2cdcf35c84dca908a059eb20bda69f625`.
- Formal clause: Keep static/Observer facts, overall partial; preflight identity failure counterexample
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job and existing SessionModel. Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/prior-observer-static.json](../closure-focused-07/producer/prior-observer-static.json) — actual generated static/Observer facts. Generated prior facts, not fake trace identity or normalized notices. SHA256 `62122bf56675c3f6ea88830bb1731efb774083c298f13faf0a3e14ca6a4158ac`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/final-prior-report.json](../closure-focused-07/producer/final-prior-report.json) — TEST_SEAM final failure producer. JSON-equal to generated prior except analysis.status=partial; no new trace/public schema field. SHA256 `f4507555c74df9c04d2981ada52f4fa572811d21a318d6f9cc0f50215d2230d1`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel/failure producer. Existing partial/unconfirmed terminal and partition: attempted failed, recorded partial, unattempted excluded; accepted event/first receivedAt kept, no fake cleanup. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS invalid PID without attach, TEST_SEAM existing failure producer. Actual invalid-PID Observer diagnostics/identity Error kept; no identity/model/ready/window/event fabrication, overall failed with no facts. N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.

Previous missing scene `B-DENIAL-FAILOPEN`: SATISFIED. Dual-arch real denial is preserved. Final shared producer proof on actual worker/model terminal changes only status in generated prior JSON; counterexamples preserve real identity Error and reject pre-attempt ATTACH_DENIED. Mixed REAL_OS + TEST_SEAM + audit, not all-REAL_OS.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-031

| TR-031 | V03-N8 | 目标准备前/recording中退出：PROCESS_EXITED，不崩溃、不重新attach，保留前缀；root退出停止组，child退出其余继续 |

- Formal clause: 目标准备前/recording中退出：PROCESS_EXITED，不崩溃、不重新attach，保留前缀；root退出停止组，child退出其余继续
  - [artifacts/v0.3/n8-20261001/tr031-handshake-recovery-01/acceptance-mapping.json](../tr031-handshake-recovery-01/acceptance-mapping.json) — REAL_OS, independent oracle. Sealed current10/10 x64/x86 root-before/recording and child-before/prepared/recording exits; real prefix/partition/reasons/cleanup/held exits0 SHA256 `8381ab4876fb26732242c703bd741a18533131815f8046e3f86763f930da293f`.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-032

| TR-032 | V03-N8 | backend不存在、错误hash/版本/policy：BACKEND_UNAVAILABLE或BACKEND_POLICY_REJECTED，绝不搜索PATH下载替代；analyze/observe仍可用 |

- Formal clause: backend不存在、错误hash/版本/policy：BACKEND_UNAVAILABLE或BACKEND_POLICY_REJECTED，绝不搜索PATH下载替代；analyze/observe仍可用
  - [artifacts/v0.3/n8-20261001/tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json](../tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json) — TEST_SEAM. Actual private pipes/Job/frame decoder/individual ACK; malformed UTF8/JSON/overlong/nonce/duplicate/backward/gap/pipe-break;9asset/descriptor guards SHA256 `b2c14a505cea4dc2d3923219ae5999bd9cb9b9f0a90bc725df3425a18599554c`.
  - [artifacts/v0.3/n8-20261001/regression-09.xml](../regression-09.xml) — TEST_SEAM. 14 actual regression groups including wire/model/identity/core/runtime; exact current unchanged source closure SHA256 `8dcf2d02a78445ba44ed731736187cf2e79e76f3498d3db10eb35fdbcacf29cd`.
  - [artifacts/v0.3/n8-20261001/tr032-backend-missing-x64-01/result.json](../tr032-backend-missing-x64-01/result.json) — REAL_OS, independent oracle. Fixed unavailable backend, no PATH/fallback, Observer/business/held exit0 retained SHA256 `a100b9bda745915a8813d047b70aa5c5e54547f797bf85d182e0a80faba3766b`.
  - [artifacts/v0.3/n8-20261001/tr032-backend-missing-x86-01/result.json](../tr032-backend-missing-x86-01/result.json) — REAL_OS, independent oracle. Fixed unavailable backend, no PATH/fallback, Observer/business/held exit0 retained SHA256 `d36cc35f75da7c9f44f4f1eb93dde5fc25759bba4219daa1107a31c8b4906f33`.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-033

| TR-033 | V03-N8 | unsupported ARM/unknown模型输入：拒绝trace而非猜x64；静态/Observer结果保持 |

- Formal clause: ARM/unknown model inputs reject trace without guessing architecture
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job and existing SessionModel. Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
  - [tests/trace_n8_closure_tests.cpp](../../../../tests/trace_n8_closure_tests.cpp) — source review of executed TEST_SEAM. Final cumulative compact UTF8 raw16MiB charge with1279 accepted16776988 bytes, next13118 rejected, count20000 request cap; paired with F/M, not source-only PASS. SHA256 `c0ce3a9b4ff42534b1f3b8c44c71dd74d6236a3e5067999a9f315c4add044dd4`.
- Formal clause: Keep generated static/Observer facts; no identity/ready/window/event fabrication
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job and existing SessionModel. Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/prior-observer-static.json](../closure-focused-07/producer/prior-observer-static.json) — actual generated static/Observer facts. Generated prior facts, not fake trace identity or normalized notices. SHA256 `62122bf56675c3f6ea88830bb1731efb774083c298f13faf0a3e14ca6a4158ac`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/final-prior-report.json](../closure-focused-07/producer/final-prior-report.json) — TEST_SEAM final failure producer. JSON-equal to generated prior except analysis.status=partial; no new trace/public schema field. SHA256 `f4507555c74df9c04d2981ada52f4fa572811d21a318d6f9cc0f50215d2230d1`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS invalid PID without attach, TEST_SEAM existing failure producer. Actual invalid-PID Observer diagnostics/identity Error kept; no identity/model/ready/window/event fabrication, overall failed with no facts. N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.

Previous missing scene `A-UNSUPPORTED-BRIDGE`: SATISFIED. Current final tests bridge actual Observer unknown lease and explicit ARM64 model lease to ARCHITECTURE_UNSUPPORTED. Actual contained worker terminal for unsupported frozen MODEL INPUT excludes without native attach or trace facts; shared producer preserves old facts. This is not ARM hardware REAL_OS support.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-034

| TR-034 | V03-N4,N5,N8 | 单hook失败、全部失败、late load/unload/reload与partial coverage：late-load在首个coverage/event前发bindingRegistered并由host接纳/ACK；unload关闭原窗口、终结generation，此后旧binding拒绝新eventId；reload产生下一generation+新bindingId+新registration+新窗口，即使地址重用也保留旧binding/事实。先引用后注册、错generation为PROTOCOL_ERROR且不造t事实；各binding状态与partial/failed/not_observed区分正确 |

- Formal clause: 单hook失败、全部失败、late load/unload/reload与partial coverage：late-load在首个coverage/event前发bindingRegistered并由host接纳/ACK；unload关闭原窗口、终结generation，此后旧binding拒绝新eventId；reload产生下一generation+新bindingId+新registration+新窗口，即使地址重用也保留旧binding/事实。先引用后注册、错generation为PROTOCOL_ERROR且不造t事实；各binding状态与partial/failed/not_observed区分正确
  - [artifacts/v0.3/n8-20261001/regression-09.xml](../regression-09.xml) — TEST_SEAM. 14 actual regression groups including wire/model/identity/core/runtime; exact current unchanged source closure SHA256 `8dcf2d02a78445ba44ed731736187cf2e79e76f3498d3db10eb35fdbcacf29cd`.
  - [artifacts/v0.3/n8-20261001/complete-gate-07/pre-attach-gate.json](../complete-gate-07/pre-attach-gate.json) — source audit, policy audit, independent oracle. Default19/probe20 isolation, source/binary/native policy/provenance/Job/PE/dependencies and dual-arch unattached unmap/held exits SHA256 `88f40084a6f374dcb9884807da1eb877b1e1f0a434e8fa0d76f17cf8fb3907b6`.
  - [artifacts/v0.3/n8-20261001/tr034-B-x64-01/result.json](../tr034-B-x64-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `037385cffcec376577fa074eb54e8908cb58c21c7fdeb18c6a9d77556af52852`.
  - [artifacts/v0.3/n8-20261001/tr034-B-x86-01/result.json](../tr034-B-x86-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `80480192f00d541e4dc3ad29aaddde5a6ff4e82b920b2ea32678e8ec4b6377d2`.
  - [artifacts/v0.3/n8-20261001/tr034-B-ack-x64-01/result.json](../tr034-B-ack-x64-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `63069bf3cd95bcbd54654ba73fd5fae2f36940fe3af613f471abd185422b9131`.
  - [artifacts/v0.3/n8-20261001/tr034-B-ack-x86-01/result.json](../tr034-B-ack-x86-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `c9d40fb10c8d46a528e481e7132940b088482b1ea6edd2f84c175d6e4526920c`.
  - [artifacts/v0.3/n8-20261001/tr034-B-threads-x64-01/result.json](../tr034-B-threads-x64-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `fbd0b062ed3d0c4da12054678946e1af0ad42e111797838e3f4732d48bf542f7`.
  - [artifacts/v0.3/n8-20261001/tr034-B-threads-x86-01/result.json](../tr034-B-threads-x86-01/result.json) — REAL_OS, independent oracle. Approved B actual missing/late registration ACK/unmap/reload/new generation/binding ID/window, plusACK-delay/four-thread variants SHA256 `4d255e0391c1760a2cc2d7bce93aba5417c49639bfdecf7aa5d54c879dc1ebe6`.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-035

| TR-035 | V03-N8 | wire/private transport层：script error、畸形/越长frame、nonce错、duplicate/backward/gap batchSequence、pipe断；batchSequence从1严格逐一递增，重复帧不是正常retry（本版无可靠重传）。非法协议为PROTOCOL_ERROR并终止backend会话，pipe断为IPC_ERROR；缺口/无法界定损失报告lossUnknown与已证下界，保留旧facts，无Frida消息泄漏。不得套用TR-017 normalized event幂等把duplicate wire frame判通过 |

- Formal clause: Malformed/overlong/nonce/duplicate/backward/gap/pipe-break; strict sequence and individual ACK
  - [artifacts/v0.3/n8-20261001/tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json](../tr031-handshake-recovery-01/focused-01/affected-wire-pipe-actual/result.json) — TEST_SEAM actual private pipe/frame/Job. Existing current malformed/UTF8/duplicate-key/overlong/nonce/duplicate/backward/gap/pipe-break negatives,9 fixed asset/descriptor guards; individual ACK protocol. SHA256 `b2c14a505cea4dc2d3923219ae5999bd9cb9b9f0a90bc725df3425a18599554c`.
  - [artifacts/v0.3/n8-20261001/pump-proof-06/manifest.json](../pump-proof-06/manifest.json) — TEST_SEAM actual shared private pipe/pump/ACK/pinned local backend. OLD cleanup FAIL/NEW120 frames120 separate ACKs within absolute3s; cap, bad ACK and expired/unconfirmed negatives PASS. No normalized fake input or historical native-stall repair claim. SHA256 `ba91fe1373f63132a8da52b1c35719ce929386d32edb2f959d19e484dcae3413`.
- Formal clause: Actual raw Frida SCRIPT_ERROR callback; no raw description/stack leakage
  - [artifacts/v0.3/n8-20261001/closure-focused-07/callback-test.log](../closure-focused-07/callback-test.log) — TEST_SEAM exact2s pinned-native cancellation and actual raw Frida callback/queue/poll. 2000ms GCancellable, first cause immutable; actual SCRIPT_ERROR classification/sanitization, shared ownership/cleanup and no late-ACK revival. No real target attach in this seam. SHA256 `b951b86d3c901f612b6e0a5b1816325ac0f380e5ab2a5338e908bb531e7baeb7`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
- Formal clause: Retained old facts, known lower bound/unknown loss, terminal ownership and no normalized-dedup loophole
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job and existing SessionModel. Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/prior-observer-static.json](../closure-focused-07/producer/prior-observer-static.json) — actual generated static/Observer facts. Generated prior facts, not fake trace identity or normalized notices. SHA256 `62122bf56675c3f6ea88830bb1731efb774083c298f13faf0a3e14ca6a4158ac`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/final-prior-report.json](../closure-focused-07/producer/final-prior-report.json) — TEST_SEAM final failure producer. JSON-equal to generated prior except analysis.status=partial; no new trace/public schema field. SHA256 `f4507555c74df9c04d2981ada52f4fa572811d21a318d6f9cc0f50215d2230d1`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel/failure producer. Existing partial/unconfirmed terminal and partition: attempted failed, recorded partial, unattempted excluded; accepted event/first receivedAt kept, no fake cleanup. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-normalized-unit.log](../closure-recovery-02/affected-normalized-unit.log) — TEST_SEAM existing normalized/model. Actual30-case execution log; paired with exact binary and source from R/F. SHA256 `8c4586f27943d3ac4cca7d09829326cf188bed758ff3d7f379c2140cc96f1c07`.
  - [artifacts/v0.3/n8-20261001/pump-proof-06/manifest.json](../pump-proof-06/manifest.json) — TEST_SEAM actual shared private pipe/pump/ACK/pinned local backend. OLD cleanup FAIL/NEW120 frames120 separate ACKs within absolute3s; cap, bad ACK and expired/unconfirmed negatives PASS. No normalized fake input or historical native-stall repair claim. SHA256 `ba91fe1373f63132a8da52b1c35719ce929386d32edb2f959d19e484dcae3413`.
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.

Previous missing scene `B-SCRIPT-ERROR-CALLBACK`: SATISFIED. Actual Frida-message callback enters existing bounded raw queue/engine poll, emits sanitized SCRIPT_ERROR and completes actual owned cleanup/late-ACK negative. Existing actual pipe/wire negatives and producer/model prefix/loss proofs complete the composition; no injected fake normalized error or target-stall root claim.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-036

| TR-036 | V03-N8 | attach超时、用户取消、清理逾期：2s/10s/3s预算、cleanup unconfirmed，不误报正常complete；自己worker可收尾，目标继续；未尝试队列全部excluded，已尝试未recording为failed，已recording提前停止为partial |

- Formal clause: Exact2s attempt and immutable cancellation cause
  - [artifacts/v0.3/n8-20261001/closure-focused-07/callback-test.log](../closure-focused-07/callback-test.log) — TEST_SEAM exact2s pinned-native cancellation and actual raw Frida callback/queue/poll. 2000ms GCancellable, first cause immutable; actual SCRIPT_ERROR classification/sanitization, shared ownership/cleanup and no late-ACK revival. No real target attach in this seam. SHA256 `b951b86d3c901f612b6e0a5b1816325ac0f380e5ab2a5338e908bb531e7baeb7`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- Formal clause: Actual10s preparing watchdog and worker close/deinit
  - [artifacts/v0.3/n8-20261001/closure-focused-07/budget/result.json](../closure-focused-07/budget/result.json) — TEST_SEAM actual10s private-pipe/pump/Job/pinned-native watchdog. Actual10s preparing timeout,24 leases, individual ordered ACKs, TRACE_TIMEOUT; native close/deinit0ms, held worker exit0. No target or synthetic normalized notices. SHA256 `7fec0c79a04f2b5c38db783ddb33d4996a092da0e8435e023aa2f1f624dbeec1`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- Formal clause: Absolute stop+3s cleanup, complete/expired negatives and unconfirmed truth
  - [artifacts/v0.3/n8-20261001/pump-proof-06/manifest.json](../pump-proof-06/manifest.json) — TEST_SEAM actual shared private pipe/pump/ACK/pinned local backend. OLD cleanup FAIL/NEW120 frames120 separate ACKs within absolute3s; cap, bad ACK and expired/unconfirmed negatives PASS. No normalized fake input or historical native-stall repair claim. SHA256 `ba91fe1373f63132a8da52b1c35719ce929386d32edb2f959d19e484dcae3413`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-normalized-unit.log](../closure-recovery-02/affected-normalized-unit.log) — TEST_SEAM existing normalized/model. Actual30-case execution log; paired with exact binary and source from R/F. SHA256 `8c4586f27943d3ac4cca7d09829326cf188bed758ff3d7f379c2140cc96f1c07`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel/failure producer. Existing partial/unconfirmed terminal and partition: attempted failed, recorded partial, unattempted excluded; accepted event/first receivedAt kept, no fake cleanup. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
- Formal clause: Dual-arch real preparing/recording cancellation; targets continue
  - [artifacts/v0.3/n8-20261001/tr036-cancel-preparing-x64-01/result.json](../tr036-cancel-preparing-x64-01/result.json) — REAL_OS, independent owned-fixture oracle. Genuine preparing cancellation, current default08/fixture, actual controller02 unaffected branch; worker closure and held target exit0. Current03 execution not retroactively claimed. SHA256 `1a240b580180f4b401371eb0ee3bc499d6ce916152374a728f9ee68277791802`.
  - [artifacts/v0.3/n8-20261001/tr036-cancel-preparing-x86-01/result.json](../tr036-cancel-preparing-x86-01/result.json) — REAL_OS, independent owned-fixture oracle. Genuine x86 preparing cancellation and held exit0; current product hashes, original controller02 label retained. SHA256 `1ae8c641c665eb9bbdb6e90c750d63f163a624b66306c021617dd82c3e520024`.
  - [artifacts/v0.3/n8-20261001/tr036-cancel-recording-x64-01/result.json](../tr036-cancel-recording-x64-01/result.json) — REAL_OS, independent owned-fixture oracle. Genuine recording cancellation, honest partial and cleanup/worker/target held exit; original controller02 path reviewed unchanged. SHA256 `bb1a61c96b2a17d45de8d7cab352a0231a6b998db29d33037972bac358a00af8`.
  - [artifacts/v0.3/n8-20261001/tr036-cancel-recording-x86-01/result.json](../tr036-cancel-recording-x86-01/result.json) — REAL_OS, independent owned-fixture oracle. Genuine x86 recording cancellation, retained prefix and held exit0; no new recording/cancel attach. SHA256 `1f6502e73f2f67338c578c72091e35a5f361290e688201ce18cf5c3ca9b72a66`.
- Formal clause: Unattempted excluded, attempted failed, recorded early-stop partial; preserved final facts
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel/failure producer. Existing partial/unconfirmed terminal and partition: attempted failed, recorded partial, unattempted excluded; accepted event/first receivedAt kept, no fake cleanup. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job and existing SessionModel. Actual default worker describe/stop/individual ACK/exit0, unsupported MODEL INPUT excluded before attach; closed model failed feeds same producer, only prior analysis.status changes. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/prior-observer-static.json](../closure-focused-07/producer/prior-observer-static.json) — actual generated static/Observer facts. Generated prior facts, not fake trace identity or normalized notices. SHA256 `62122bf56675c3f6ea88830bb1731efb774083c298f13faf0a3e14ca6a4158ac`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/producer/final-prior-report.json](../closure-focused-07/producer/final-prior-report.json) — TEST_SEAM final failure producer. JSON-equal to generated prior except analysis.status=partial; no new trace/public schema field. SHA256 `f4507555c74df9c04d2981ada52f4fa572811d21a318d6f9cc0f50215d2230d1`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-normalized-unit.log](../closure-recovery-02/affected-normalized-unit.log) — TEST_SEAM existing normalized/model. Actual30-case execution log; paired with exact binary and source from R/F. SHA256 `8c4586f27943d3ac4cca7d09829326cf188bed758ff3d7f379c2140cc96f1c07`.

Previous missing scene `B-EXACT-BUDGETS`: SATISFIED. Actual exact2s native timer and actual10s private-pump watchdog now supplement existing absolute3s complete/expired cases and real dual-arch cancellation. Internal callback/native ownership closes/deinits; budgets unchanged. Does not establish historical native preparation root.

Previous missing scene `B-FAILURE-PARTITION`: SATISFIED. Current existing SessionModel and final producer retain accepted prefix, immutable timeout/cancel and partial/unconfirmed state; all unattempted settle excluded, attempted-not-recording failed, recorded partial. No fake sessionStopped/coverage close or successful detach.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-037

| TR-037 | V03-N8,N10 | 高频真实GetLocalTime+小max-events；满队列、raw字节、host内存、binding/map上限seam：停止新采集、known/unknown loss诚实，无无限缓存/静默丢失 |

- Formal clause: High-rate actual GetLocalTime with small max-events
  - [artifacts/v0.3/n8-20261001/tr037-small-max-x64-02/result.json](../tr037-small-max-x64-02/result.json) — REAL_OS, independent fixture command/business/held-exit oracle. Sealed actual28 supported GetLocalTime calls/4 threads, maxEvents4, retained4, honest known/unknown loss, valid refs and target held OS exit0; controller02 exact unchanged normal branch. SHA256 `fa97052cd1ab386fe609ffa69f8be2be5f9b00e4215d44d16e929823f14bcb18`.
  - [artifacts/v0.3/n8-20261001/tr037-small-max-x86-01/result.json](../tr037-small-max-x86-01/result.json) — REAL_OS, independent fixture command/business/held-exit oracle. Same sealed x86 small-max4/28 actual calls/retained4 and held exit0. No count1000 protocol expansion or re-execution. SHA256 `543365fa03e4c519f1d178cbba27306b1d4208ed9373243810920bd8131b0d25`.
- Formal clause: Queue/raw/in-flight/loss bounds, stop without silent drop
  - [artifacts/v0.3/n8-20261001/stage-audit-12/trace_agent_queue_tests.log](../stage-audit-12/trace_agent_queue_tests.log) — TEST_SEAM actual fixed agent VM. Queue256 records/512KiB including in-flight, bounded flights/raw packets and honest loss/backpressure cases. SHA256 `c49f49c2470faf0d0080ce6bba5aaa7158897ee4ace8b29443f9f28ca7b8f94e`.
  - [artifacts/v0.3/n8-20261001/pump-proof-06/manifest.json](../pump-proof-06/manifest.json) — TEST_SEAM actual shared private pipe/pump/ACK/pinned local backend. OLD cleanup FAIL/NEW120 frames120 separate ACKs within absolute3s; cap, bad ACK and expired/unconfirmed negatives PASS. No normalized fake input or historical native-stall repair claim. SHA256 `ba91fe1373f63132a8da52b1c35719ce929386d32edb2f959d19e484dcae3413`.
  - [artifacts/v0.3/n8-20261001/stage-audit-12/result.json](../stage-audit-12/result.json) — source audit, binary audit, policy audit, TEST_SEAM fixed agent. Current373-input stage binds queue/map/model sources and current no-target policy proofs; exact source/binary hashes, not complete admission by itself. SHA256 `a02935929abaddbc55a206cacdadddf8938c5d231798eed06eb134f3b8d7bc76`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
- Formal clause: Cumulative compact raw16MiB and existing raw/event limits
  - [artifacts/v0.3/n8-20261001/closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM. Frozen final source and compile/link/binary hashes for five cases/2665 assertions, actual raw callback and no-target budget proof. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
  - [artifacts/v0.3/n8-20261001/closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model. Final5/2665 PASS: unsupported bridge, immutable generated facts, exact raw byte limit and truthful terminal failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
  - [tests/trace_n8_closure_tests.cpp](../../../../tests/trace_n8_closure_tests.cpp) — source review of executed TEST_SEAM. Final cumulative compact UTF8 raw16MiB charge with1279 accepted16776988 bytes, next13118 rejected, count20000 request cap; paired with F/M, not source-only PASS. SHA256 `c0ce3a9b4ff42534b1f3b8c44c71dd74d6236a3e5067999a9f315c4add044dd4`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
- Formal clause: Host normalized owned-buffer32MiB seam
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-normalized-unit.log](../closure-recovery-02/affected-normalized-unit.log) — TEST_SEAM existing normalized/model. Actual30-case execution log; paired with exact binary and source from R/F. SHA256 `8c4586f27943d3ac4cca7d09829326cf188bed758ff3d7f379c2140cc96f1c07`.
  - [tests/trace_tests.cpp](../../../../tests/trace_tests.cpp) — source review of executed TEST_SEAM. Executed current case bodies: binding64 cap includes prior generations; duplicate free; normalized owned-buffer charge stops before32MiB, preserving earlier facts. Paired with R/RL, not source-only PASS. SHA256 `c949cdb5dc320e307369344128385cf07b7480091f7e8425f67f4f9429613f84`.
  - [artifacts/v0.3/n8-20261001/stage-audit-12/result.json](../stage-audit-12/result.json) — source audit, binary audit, policy audit, TEST_SEAM fixed agent. Current373-input stage binds queue/map/model sources and current no-target policy proofs; exact source/binary hashes, not complete admission by itself. SHA256 `a02935929abaddbc55a206cacdadddf8938c5d231798eed06eb134f3b8d7bc76`.
- Formal clause: Binding64 including retained generations and65th rejection
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM existing normalized/model. Exact final model binary;30 existing cases/2092 assertions including binding64, normalized32MiB, driver/loss/classification negatives. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
  - [artifacts/v0.3/n8-20261001/closure-recovery-02/affected-normalized-unit.log](../closure-recovery-02/affected-normalized-unit.log) — TEST_SEAM existing normalized/model. Actual30-case execution log; paired with exact binary and source from R/F. SHA256 `8c4586f27943d3ac4cca7d09829326cf188bed758ff3d7f379c2140cc96f1c07`.
  - [tests/trace_tests.cpp](../../../../tests/trace_tests.cpp) — source review of executed TEST_SEAM. Executed current case bodies: binding64 cap includes prior generations; duplicate free; normalized owned-buffer charge stops before32MiB, preserving earlier facts. Paired with R/RL, not source-only PASS. SHA256 `c949cdb5dc320e307369344128385cf07b7480091f7e8425f67f4f9429613f84`.
- Formal clause: Map4096 active/history and4097 rejection
  - [artifacts/v0.3/n8-20261001/stage-audit-12/trace_agent_map_tests.log](../stage-audit-12/trace_agent_map_tests.log) — TEST_SEAM actual fixed agent VM. 4096 active/historical maps and4097 rejection; bounded history, immutable budget/stop epoch and unknown caller. SHA256 `7757a2d9dcff43c5fb735c16f40bb255ccf7ac3751db8a942daf9967f764cb28`.
  - [artifacts/v0.3/n8-20261001/stage-audit-12/result.json](../stage-audit-12/result.json) — source audit, binary audit, policy audit, TEST_SEAM fixed agent. Current373-input stage binds queue/map/model sources and current no-target policy proofs; exact source/binary hashes, not complete admission by itself. SHA256 `a02935929abaddbc55a206cacdadddf8938c5d231798eed06eb134f3b8d7bc76`.

Previous missing scene `A-TOTAL-RAW-BYTES`: SATISFIED. Final independent compact byte accounting accepts16776988 bytes/1279 entries and rejects next13118-byte record before16MiB, preserving prefix and known lower bound/unknown loss. Existing maxEvents20000 request boundary remains fixed. Sealed real maxEvents4 dual-arch oracle supplies actual workload coverage.

Previous missing scene `A-RESOURCE-CLOSURE`: SATISFIED. Exact current agent/pump queue256/512KiB/in-flight/loss proofs plus executed normalized32MiB/binding64 cases and4096/4097 map proof now explicitly cross-referenced. No unlimited cache or silent cap bypass. Public revision4 appended JSON and N10 consolidated perf are not claimed here.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## TR-047

| TR-047 | V03-N8,N10 | 隐私/安全审计：仅固定profile、无CommandLine/TZ值/时间数据/registry内容；无remote/network/自定义agent、目标launcher、Detours/Adapter/V1越界 |

- Formal clause: Privacy/dataflow fixed interface, no business/TZ/CommandLine/registry/remote/custom-agent/launcher/Adapter/V1
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
- Formal clause: Fresh current binary/default19/probe20 TEST_ONLY isolation and policy provenance
  - [artifacts/v0.3/n8-20261001/complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle. Fresh COMPLETE gate09/672: exact source/native/binary provenance, policy/Job and approved default19/probe20 descriptor/script/header isolation. Admission, not all-REAL_OS acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.
  - [artifacts/v0.3/n8-20261001/closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit. Ten current privacy/dataflow/fixed-interface checks, actual producer consistency and current invalid-PID host preflight;687 input records. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.

Previous missing scene `A-SAFETY-INTERFACE-CLOSURE`: SATISFIED. Dedicated current ten-check privacy/dataflow audit and gate09 exact embedded descriptor/script/header/binary isolation establish fixed19 default and approved fixed20 probe. No INTERNAL/test input leaks into default; no public scripts/addresses/remote/launcher/V1 interface. Levels are source/policy/binary audit, not all-REAL_OS.

Historical FAIL remains retained; no prior cell/gate/diagnostic is rewritten.

## Boundaries

Current gate09/672, default08/probe08/host09/controller03/fixtures unchanged. Old controller02 executions remain labeled02 and are reused only on reviewed unchanged paths. TR03110/10, TR037 small-max and N7 are sealed. No source/tool/test drift, native rebuild, attach, timeout/queue/cap/worker/ACK/Job/privilege/ACL/native-init/schema/contract/amendment/threshold changes.

All historical FAIL/UNKNOWN records retained: regression07 partialx2/root UNKNOWN, compilers, TR028x2/native preparation, original ACK-backpressure defect, old TR031/037 controller failures, original gate FAILs, system-UCRT lifecycle BLOCKED/historical FAIL. New accepted matrix does not determine the historical native stall root.

N9 public trace CLI/revision4 serializer/validator/findings/exit-code integration and N10 consolidated gates remain NOT_RUN. This is the N8 package acceptance composition, not a whole V0.3 or all-REAL_OS declaration.

Final consistency result and separate completion record are required before N8 COMPLETE/checkpoint/push/clean-sync. The previous rejected uniform patch is not applied.
