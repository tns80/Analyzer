# Current N8 closure evidence update —2026-10-02

Basis: unchanged V03-S1.2 + N5-AMEND-A/B-20260930; recovery base145fee8. N7 sealed; N8 NOT_COMPLETE; N9 NOT_STARTED. No new target attach.

This review-only update preserves the initial whole-TR states and original missing-scene list. New focused evidence is listed separately and does not automatically promote a whole TR. The rejected completion/map patch was not applied.

Final5 closure cases/2665 assertions; affected30 unit cases/2092 assertions; actual callback/2s and private-pipe10s proof PASS. New closure audit03 and scoped audit12/373 PASS; fresh COMPLETE gate09/672 PASS. Product/default/probe/host/controller/fixtures unchanged.

| TR | Whole state retained | New component evidence |
|---|---|---|
| TR-005 | PASS | 2 |
| TR-029 | PARTIAL | 2 |
| TR-030 | PARTIAL | 5 |
| TR-031 | PASS | 0 |
| TR-032 | PASS | 2 |
| TR-033 | PARTIAL | 3 |
| TR-034 | PASS | 2 |
| TR-035 | PARTIAL | 4 |
| TR-036 | PARTIAL | 5 |
| TR-037 | PARTIAL | 4 |
| TR-047 | PARTIAL | 2 |

## TR-005

| TR-005 | V03-N3A,N3B,N8 | policy构建源码/二进制/helper/agent依赖审计，无自动runas/SeDebugPrivilege或目标ACL修改可达路径；真实拒绝权限无UAC，无权限retry；N3A先通过构建审计才可N3B最小fixture；真实拒绝权限在N3B/N8验证，全部未过不得attach真实app |

- [closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit: Ten dedicated current privacy/dataflow/fixed-interface checks; final producer unchanged-old-facts assertions; exact-current invalid PID host preflight; current source685+ records verified. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
- [complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle: Fresh complete run from start:672 input hashes, actual default19/probe20 descriptor/embed/native provenance/isolation, Job, fixture/unmap/held-exit checks PASS. Admission alone is not whole-TR acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.

## TR-029

| TR-029 | V03-N8 | invalid PID真实用例：NOT_OBSERVED/trace failed、无假身份/event；无基础事实overall failed |

Original missing-scene entries retained for explicit review: A-INVALID-PID-PROVENANCE.
- [closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS without attach, TEST_SEAM failure producer: Actual invalid PID Observer/native error retained; no identity or SessionModel fabricated, no attach, no facts and overall failed. Public N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
- [closure-audit-03/invalid-pid/result.json](../closure-audit-03/invalid-pid/result.json) — REAL_OS without attach: Current exact host09 command and SHA, actual Windows NOT_OBSERVED/nativeError87, no worker/identity/event, failed Observer. SHA256 `af70cdfbf0899b8085cd85799b8dba79aa2841c585fbf5fefa6dc41004b893fb`.

## TR-030

| TR-030 | V03-N8 | REAL_OS拒绝权限+明确TEST_SEAM反例：先成功验证V0.2 identity/creation ticks/path/architecture/lease，host登记目标尝试，实际OS/backend attach被拒绝才预期ATTACH_DENIED；验证无自动提权/UAC/SeDebugPrivilege enable/权限retry/目标ACL修改，已有static/runtime保留、overall partial。身份取得失败只用NOT_OBSERVED/IDENTITY_UNVERIFIED/TARGET_IDENTITY_MISMATCH等实际原因且不调用attach，不能作ATTACH_DENIED唯一oracle；若无真实可验证身份且attach拒绝场景则BLOCKED，不以seam替代REAL_OS |

Original missing-scene entries retained for explicit review: B-DENIAL-FAILOPEN.
- [closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM: Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- [closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job: Unsupported architecture MODEL INPUT, actual worker describes and stops, individual ACK, exit0; existing SessionModel is closed/failed, zero ready/binding/window/event. Internal producer changes only analysis.status in real generated prior static/Observer JSON. Public N9 CLI NOT_RUN. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.
- [closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel: Existing model partial/unconfirmed terminal, one accepted event/first receivedAt preserved, same producer changes only prior analysis.status. Model inputs are seam, not REAL_OS attach. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
- [closure-focused-07/producer/invalid-preflight-producer.json](../closure-focused-07/producer/invalid-preflight-producer.json) — REAL_OS without attach, TEST_SEAM failure producer: Actual invalid PID Observer/native error retained; no identity or SessionModel fabricated, no attach, no facts and overall failed. Public N9 CLI NOT_RUN. SHA256 `0b2417e2b93a437dbd59fa5818d44e8eea64220ecd99da1ae55dbbc84c4b4a21`.
- [closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM: Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.

## TR-031

| TR-031 | V03-N8 | 目标准备前/recording中退出：PROCESS_EXITED，不崩溃、不重新attach，保留前缀；root退出停止组，child退出其余继续 |

Sealed exact-current evidence unchanged; no REAL_OS replay.

## TR-032

| TR-032 | V03-N8 | backend不存在、错误hash/版本/policy：BACKEND_UNAVAILABLE或BACKEND_POLICY_REJECTED，绝不搜索PATH下载替代；analyze/observe仍可用 |

- [closure-focused-07/producer/unavailable-producer.json](../closure-focused-07/producer/unavailable-producer.json) — TEST_SEAM actual fixed asset admission: Actual BACKEND_UNAVAILABLE exception before model/worker; same failure status policy makes prior report partial without altering existing facts. No fake normalized message. SHA256 `62af06f9d20ac9dd20ae9c9abb8f3ff9d80d2072a56d873a41a8f7d99473d9a7`.
- [closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM: Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.

## TR-033

| TR-033 | V03-N8 | unsupported ARM/unknown模型输入：拒绝trace而非猜x64；静态/Observer结果保持 |

Original missing-scene entries retained for explicit review: A-UNSUPPORTED-BRIDGE.
- [closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM: Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- [closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model: Cumulative compact raw16776988 bytes/1279 retained; next13118 refused before16MiB with known lower bound and unknown loss, normalized11275388. Five final cases include unknown/ARM bridge and honest failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
- [closure-focused-07/producer/result.json](../closure-focused-07/producer/result.json) — TEST_SEAM actual contained worker/pipe/Job: Unsupported architecture MODEL INPUT, actual worker describes and stops, individual ACK, exit0; existing SessionModel is closed/failed, zero ready/binding/window/event. Internal producer changes only analysis.status in real generated prior static/Observer JSON. Public N9 CLI NOT_RUN. SHA256 `7dd23d74da2dc14703d94b912d3539fbd9382ce0f1c5ab3b0920d1cf1416141c`.

## TR-034

| TR-034 | V03-N4,N5,N8 | 单hook失败、全部失败、late load/unload/reload与partial coverage：late-load在首个coverage/event前发bindingRegistered并由host接纳/ACK；unload关闭原窗口、终结generation，此后旧binding拒绝新eventId；reload产生下一generation+新bindingId+新registration+新窗口，即使地址重用也保留旧binding/事实。先引用后注册、错generation为PROTOCOL_ERROR且不造t事实；各binding状态与partial/failed/not_observed区分正确 |

- [closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM: Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
- [complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle: Fresh complete run from start:672 input hashes, actual default19/probe20 descriptor/embed/native provenance/isolation, Job, fixture/unmap/held-exit checks PASS. Admission alone is not whole-TR acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.

## TR-035

| TR-035 | V03-N8 | wire/private transport层：script error、畸形/越长frame、nonce错、duplicate/backward/gap batchSequence、pipe断；batchSequence从1严格逐一递增，重复帧不是正常retry（本版无可靠重传）。非法协议为PROTOCOL_ERROR并终止backend会话，pipe断为IPC_ERROR；缺口/无法界定损失报告lossUnknown与已证下界，保留旧facts，无Frida消息泄漏。不得套用TR-017 normalized event幂等把duplicate wire frame判通过 |

Original missing-scene entries retained for explicit review: B-SCRIPT-ERROR-CALLBACK.
- [closure-focused-07/callback-test.log](../closure-focused-07/callback-test.log) — TEST_SEAM pinned native/raw callback: Exact2s GCancellable plus actual Frida message callback/raw queue/poll SCRIPT_ERROR sanitization, owned cleanup and late-ACK non-revival. Historical target native stall root NOT_PROVED. SHA256 `b951b86d3c901f612b6e0a5b1816325ac0f380e5ab2a5338e908bb531e7baeb7`.
- [closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM: Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- [closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM: Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
- [closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit: Ten dedicated current privacy/dataflow/fixed-interface checks; final producer unchanged-old-facts assertions; exact-current invalid PID host preflight; current source685+ records verified. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.

## TR-036

| TR-036 | V03-N8 | attach超时、用户取消、清理逾期：2s/10s/3s预算、cleanup unconfirmed，不误报正常complete；自己worker可收尾，目标继续；未尝试队列全部excluded，已尝试未recording为failed，已recording提前停止为partial |

Original missing-scene entries retained for explicit review: B-EXACT-BUDGETS, B-FAILURE-PARTITION.
- [closure-focused-07/callback-test.log](../closure-focused-07/callback-test.log) — TEST_SEAM pinned native/raw callback: Exact2s GCancellable plus actual Frida message callback/raw queue/poll SCRIPT_ERROR sanitization, owned cleanup and late-ACK non-revival. Historical target native stall root NOT_PROVED. SHA256 `b951b86d3c901f612b6e0a5b1816325ac0f380e5ab2a5338e908bb531e7baeb7`.
- [closure-focused-07/budget/result.json](../closure-focused-07/budget/result.json) — TEST_SEAM actual private pipe/pump/Job/pinned native: Actual10s preparing watchdog:24 leases, ordered individual ACKs, immutable TRACE_TIMEOUT, shared native close0ms and held worker exit0. No target or normalized fake ready/coverage/event. SHA256 `7fec0c79a04f2b5c38db783ddb33d4996a092da0e8435e023aa2f1f624dbeec1`.
- [closure-focused-07/producer/partial-producer.json](../closure-focused-07/producer/partial-producer.json) — TEST_SEAM existing SessionModel: Existing model partial/unconfirmed terminal, one accepted event/first receivedAt preserved, same producer changes only prior analysis.status. Model inputs are seam, not REAL_OS attach. SHA256 `893d1ad307c6f46103d841bf19d6ce0592de5ce6c75acba305be7d1e2e9115d3`.
- [closure-focused-07/manifest.json](../closure-focused-07/manifest.json) — TEST_SEAM: Final source frozen before build and checked after: five cases/2665 assertions; actual callback and no-target private pipe/Job10s watchdog PASS. SHA256 `ef9751cb988ee1471c4ac573706f878b9e26e9db8f1921baaecd3e0ddd401f11`.
- [closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM: Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.

## TR-037

| TR-037 | V03-N8,N10 | 高频真实GetLocalTime+小max-events；满队列、raw字节、host内存、binding/map上限seam：停止新采集、known/unknown loss诚实，无无限缓存/静默丢失 |

Original missing-scene entries retained for explicit review: A-TOTAL-RAW-BYTES, A-RESOURCE-CLOSURE.
- [closure-focused-07/model-test.log](../closure-focused-07/model-test.log) — TEST_SEAM existing model: Cumulative compact raw16776988 bytes/1279 retained; next13118 refused before16MiB with known lower bound and unknown loss, normalized11275388. Five final cases include unknown/ARM bridge and honest failure partition. SHA256 `718924ec456600742d8cf4320565e9822144e6a79d8eb35d89b6cbb5054e2cbe`.
- [closure-recovery-02/affected-regression.json](../closure-recovery-02/affected-regression.json) — TEST_SEAM: Same final model binary:30 existing normalized/model unit cases/2092 assertions PASS. Fixed producer path excluded here to preserve previous files. SHA256 `8c6b46427a159f2f71afe5fe203f172f97b4c2e93cd03f92cfa32240f762bafa`.
- [stage-audit-12/trace_agent_queue_tests.log](../stage-audit-12/trace_agent_queue_tests.log) — TEST_SEAM actual fixed agent VM: Current queue/cap/in-flight/loss tests PASS; no product/default/probe source drift. SHA256 `c49f49c2470faf0d0080ce6bba5aaa7158897ee4ace8b29443f9f28ca7b8f94e`.
- [stage-audit-12/trace_agent_map_tests.log](../stage-audit-12/trace_agent_map_tests.log) — TEST_SEAM actual fixed agent VM: Actual4096 active/history map bound and4097 rejection PASS; immutable budget/stop epoch and caller unknown. SHA256 `7757a2d9dcff43c5fb735c16f40bb255ccf7ac3751db8a942daf9967f764cb28`.

## TR-047

| TR-047 | V03-N8,N10 | 隐私/安全审计：仅固定profile、无CommandLine/TZ值/时间数据/registry内容；无remote/network/自定义agent、目标launcher、Detours/Adapter/V1越界 |

Original missing-scene entries retained for explicit review: A-SAFETY-INTERFACE-CLOSURE.
- [closure-audit-03/result.json](../closure-audit-03/result.json) — source audit, policy audit, hash/provenance audit: Ten dedicated current privacy/dataflow/fixed-interface checks; final producer unchanged-old-facts assertions; exact-current invalid PID host preflight; current source685+ records verified. SHA256 `7b824cff3e2efec4e1cb0d69878688977e5d9601be6d02b2922a20315c3bc5cf`.
- [complete-gate-09/pre-attach-gate.json](../complete-gate-09/pre-attach-gate.json) — source audit, binary audit, policy audit, independent unattached oracle: Fresh complete run from start:672 input hashes, actual default19/probe20 descriptor/embed/native provenance/isolation, Job, fixture/unmap/held-exit checks PASS. Admission alone is not whole-TR acceptance. SHA256 `57a67559343926cb066ff8ce20db29d94bf924b4338c17600048bbfe2a9971cb`.

## Producer and evidence boundaries

Actual failed worker/pipe terminal uses the existing closed SessionModel plus generated static/Observer facts and one internal status policy. The partial-model case is explicitly TEST_SEAM; unavailable is an actual asset-admission exception before model/worker creation; invalid PID keeps the real Error/Observer diagnostics. Only analysis.status changes; no new trace field or schema, identity, ready, binding, window, event or detach success is invented.

N9 public trace CLI/revision4 serialization/validator/findings/exit codes and N10 consolidated final gates are NOT_RUN. The shared failure policy proof is not a claim that the public future CLI has executed.

Prior REAL_OS controller02 remains labeled02; unchanged default08/host09/fixture and reviewed unaffected control branches justify reuse. Current controller03 execution is not retroactively assigned to old cells. TR03110/10 and TR037 small-max dual arch are sealed, not rerun. N7 is not reopened.

No native init,2s/10s/absolute3s, queue/cap, worker count, ACK/order, Job/policy/privilege/ACL, schema/spec/amendment or threshold changes.

All history retained: regression07 partialx2/root UNKNOWN, compile failures, TR028 FAILx2/native preparation stalls, original ACK-backpressure defect, TR031 controller FAIL, TR037 bad-count FAIL and legacy system-UCRT BLOCKED/historical FAIL.

Approval-service stream failures are COMMAND_NOT_EXECUTED/APPROVAL_INFRA_FAILURE, not project FAIL. Separately, automatic review rejected the un-applied completion map because it uniformly assigned PASS/COMPLETE and cleared gaps. This safer evidence-only map retains whole states; the concrete seven PARTIAL decisions remain for explicit review.

Next exact action: review TR029/030/033/035/036/037/047 clause decisions against this evidence and formal rows; do not rerun sealed matrices or start N9. This checkpoint is PARTIAL, not N8 completion.
