# N5 局部需求/验收变更提案

2026-09-30；提案 ID：N5-AMEND-A/B-20260930。**PROPOSAL_ONLY / PENDING_USER_DECISION**。

当前正式依据仍是 V03-S1.2；本文件及 [proposed.diff](proposed.diff) 未生效、未应用，不授予实现或 attach 权限。N5 = BLOCKED；N6 = NOT_STARTED。本轮没有修改代码、native 初始化、正式契约、原始证据或冻结阈值，没有构建、attach、commit、push。

## 1. 现场、原要求与冲突

实际 cwd/top-level：`C:\Users\a6044\Documents\ChatGPT\Analyzer-Handoff`；branch：`v0.3-s1.2`；HEAD：`ec0f5c6b6d50920b8a1486c6d17bfc385687c0ae`。原 dirty 文件清单及全部 3646 个 tracked/untracked 输入文件 SHA256 见 [input-state.json](input-state.json)。N5 代码、测试、handoff、两组历史 artifacts 全部保留；不读取旧 backup branch。

原要求由 [实施规格 §2.1.1、§6/6.1](../../../V0.3_IMPLEMENTATION_SPEC.md)、[TR-010/034](../../../V0.3_ACCEPTANCE_TESTS.md)、[N5 工作包](../../../V0.3_EXECUTION_PLAN.md) 及已授权 fixture 场景共同确定：

- 固定九 Win32、十 UCRT API，两种 target 架构，真实入口与独立 oracle 验证。
- UCRT 初始不存在时，profile ready 仍为 unresolved/unavailable、无窗口；真正 late load 后才能注册、ACK、插桩、计数。
- UCRT 真卸载关闭窗口并终结 generation；真 reload 使用新 generation、新 bindingId、新注册和新窗口；地址重用不能复活旧 binding。

这里不仅验证计数，还要证明真实模块观察和解析驱动注册，未加载状态不会形成假覆盖，窗口与实际可采集时段一致，卸载后不再使用旧映射或悬空 listener。

冲突证据保留于 [loader diagnosis](../n5-20260930/loader-diagnosis/)、[原 acceptance mapping](../n5-20260930/acceptance-mapping.md)、[最小 conflict review](../n5-native-feasibility-20260930/requirement-backend-conflict.md)。独立 fixture 初始 UCRT absent，而现有 x64 已执行诊断在第一条 JS identity 前即 present；两个真实 lifecycle 尝试在等待 generation 1 时 FAIL，尚未到 unload。x86/x64 native imports 和实际 SDK objects 的 [startup chain](../n5-native-feasibility-20260930/compiled-startup-chain.json) 均证明必需 GDBus 初始化进入 GSocket type warmup → g_networking_init → WSAStartup；当前系统 WS2_32 的 CRT contracts 加载 UCRT。

已接受的有界结论：当前本机系统 DLL、固定 source/SDK、现有初始化语义下，link-only/delay-load 不能保住 JS 前 UCRT absent。x86 的完整 pre-JS runtime 诊断不能由 x64 诊断代证；x86 静态链与原真实 API smoke 的证据等级分别保留。不重做同条件研究，也不改 Frida/GLib 初始化。

## 2. 建议的新要求与明确损失

建议把本机/当前 backend 的 N5 验收拆成 A 和 B；这是一项显式的覆盖范围变更，不能解释为原要求已经实现。

**A：真实 timezone API。** 产品仍只支持 fixed tz-core-1 的原 19 项，不加新产品 profile。两种架构逐项 1/7 次、四线程每线程 N=5、caller/identity/aggregate、五个 API 的 null/non-null 分类、实际 exports/API-set/forwarder/alias、业务返回/输出和 LastError/errno 对照要求全保留。UCRT time32/time64 宽度继续与进程位数分开，UCRT context=unknown；产品不读 errno payload、TZ、结构值。fixture 独立记录这些 oracle 值。

profile ready 按当时真实模块状态注册：实际 UCRT present 就 resolved，不因 attach 前 fixture 曾 absent 而造 unavailable。实际 absent 时仍必须 unresolved/unavailable 且零窗口、不主动加载；本机缺少可执行的附加后 UCRT-absent 条件仍记 BLOCKED，不能仅凭 TEST_SEAM 改成 REAL_OS PASS。静态 CRT/inline/未支持表层名字的无假调用、profile limitation，以及 gmtime/time 不作为 timezone 证据仍必测；即使 native 引入了 UCRT，也不能据此断言 fixture 的静态实现通过 UCRT 执行。

**B：真实动态模块生命周期。** 经明确批准后，新增隔离测试构建和独立自有 DLL，在真实 Windows/current Frida 中通过同一产品代码执行 initially missing → late load → registration/ACK → coverage/真实入口 → unload → reload。要求两个 target 架构；初始无窗口、旧 placeholder 不复活、generation 递增、新 ID/注册/窗口、真实空档、旧事实保留、无旧 listener 引用、stop/cleanup/存活和自然退出均不降低。B 的事件属于测试 DLL，不能称作 UCRT 或 timezone API 事件。

保留的覆盖：A 证明实际系统 timezone 导出的解析/插桩/语义；B 证明同一观察器、resolver、绑定状态机和 host/model 在真实可卸载 PE 模块上的 lifecycle。两者联合仍不能证明系统 UCRT 自身的 load/refcount/TLS/CRT 初始化、卸载限制、内部调用、forwarder 生命周期或重新初始化语义。系统 UCRT 的 initially-missing、真实 late-load/unload/reload 验收缺口保留，不能从自有 DLL 外推。

**状态规则：** 原 S1.2 的 TR-010/034 对应 BLOCKED、两次 lifecycle FAIL、其余 NOT_RUN 永久保留在原记录。当前不变更任何状态。若批准此项，新记录必须同时列“原 S1.2 系统 UCRT 子场景：BLOCKED/历史 FAIL”和“批准补充依据下 A/B 子场景：实际状态”。只有 A/B 全部新验收与相关门禁真实 PASS 后，才可讨论以 `V03-S1.2 + N5-AMEND-A/B-20260930（批准版本/hash）` 为依据的 N5 收口；禁止写“原 S1.2 系统 UCRT 全生命周期 PASS”。拒绝提案则保持现状。此提案不是靠删除测试或改状态解除 BLOCKED。

## 3. 具体 TR 子场景与工作包

下列 A/B/legacy 后缀是 evidence case 标签，不新增 TR-053，不改变原 52 个 TR ID。所有建议新增 REAL_OS 场景当前均 **NOT_RUN**。

| 原 TR | 建议保留/新增的子场景 | 证明方式与缺口 |
|---|---|---|
| TR-007 | A 的 full profile x64 host → x86；B 的 x86 DLL 与 pointer/ABI/identity | 必须 REAL_OS，不能用旧最小 PoC 覆盖新二进制 |
| TR-008 | A：九 Win32 × x86/x64 × 1/7 | 全部真实 hook + 独立 counts oracle，保持原要求 |
| TR-009 | A：十 UCRT × x86/x64 × 1/7 | 实际 exports/time width、_tzset 仅 fixture 业务调用；完整矩阵仍 NOT_RUN |
| TR-010 | A：actual-ready state；静态/inline/unsupported 无假调用；B：自有 DLL missing/no-window；legacy：系统 UCRT attached initially missing | A/B 新实测分别记账；系统 UCRT legacy 保持 BLOCKED；模型 missing 反例仍 TEST_SEAM |
| TR-011 | A：五个 timezone 参数 API × null/non-null × 两位数 | REAL_OS oracle；不由 B 的 unknown context 替代 |
| TR-012 | A：真实系统 exports/API-set；受控 forwarder/alias 的正反例 | 系统实际解析 REAL_OS；环/8-hop/unknown 等受控输入明确 TEST_SEAM。B 只共享 resolver，不补证 UCRT 特有 chain |
| TR-013 | A：同地址去重、Kernel32/KernelBase 不双 listener、真实不同 API 嵌套 | 真实嵌套和计数 REAL_OS；受控 alias 来源单列，B 不是 19 API 验证 |
| TR-016 | A：19 项/必要 context 的四线程 N=5 与同线程不同 caller；B：probe 1/7 和四线程 N=5 的已开放窗口 | 独立 TID/caller/count oracle，raw/aggregate 分组正确；B counts 不并入 timezone 总数 |
| TR-034 | N4 normalized 顺序/旧 generation 拒绝；B 的真实 missing/late/ACK/close/reload/partial；legacy 的系统 UCRT lifecycle | B 全流程必须 REAL_OS；违规旧 ID/先引用的已有负例仍 TEST_SEAM，不得注入它们冒充 B。N8 单/全部 hook-failure、完整故障矩阵不提前宣布完成 |

业务语义/错误状态、安全与隐私延续规格 §12、TR-043/044 的既有适用要求；N5 受影响部分须配对验证，不把它们的 N10 全量验收写成完成。注册/幂等/身份链接沿用 TR-004/019/039 的共享模型，受改动影响才重跑相应既有测试；不开始 N6。

直接变更限于 N5。N4 的共享模型是被复用与必要回归的依赖，不重建 N4；N3A 是增量构建审计依赖；N8/TR-034 和 N10/N12 将来消费明确标记的新验收依据与 legacy 缺口，工作包不扩展、不启动。N9 正式 report 集成仍未开始；内部 B 结果不是产品 report/capability。

## 4. 自有 DLL、共享实现与隔离

拟定固定独立名称 `analyzer-n5-lifecycle-probe.dll`，两位数分目录、独立源码/PE/hash/build identity，固定独立导出 `AnalyzerN5LifecycleProbe`；禁止冒充 ucrtbase 或其十个 API。可采用无参数、返回固定 uint32_t 的 WINAPI/noinline 函数；x86 导出装饰由固定 .def 和 PE export audit 核对，x64 按固定 ABI。函数不访问时间/时区/环境/registry；不借这次提案增加产品参数采集。

fixture 自己按已冻结脚本 LoadLibrary 固定绝对路径、GetProcAddress 固定导出、执行调用、释放自身获得的引用。独立 oracle 记录实际返回、calls、TID、callsite、模块路径/base/size、load/free 结果、必要错误、heartbeat、自然退出；期待次数和结果预先冻结，不从 Analyzer 输出生成。Analyzer 不启动 fixture，不加载该 DLL，不调用 probe 来制造 entry。

当前源码的共享点明确如下：

- [trace_timezone_profile.js](../../../src/trace_timezone_profile.js)：当前 items 固定 19 项，含 minimalSmoke 内部过滤。建议仅把已有 resolver 算法接到内部固定描述选择处；生产永远传原 19 项，隔离测试编译时追加一个固定 probe 描述。actual export/implementation、PE forwarder、8-hop、alias 分组均走同一函数，不复制 probe resolver。probe context 由现有未匹配分类得到 unknown。
- [trace_agent_bringup.js](../../../src/trace_agent_bringup.js)：Process.attachModuleObserver、resolverEnvironment、describeBinding/considerBindings、bindingStates/bindingGenerations、install、closeModuleBindings/closeBinding、onEnter、callerAt、stop 全部同一实现。B 不拥有另一套 observer、listener、生命周期或 synthetic 通知生成器。
- [worker boundary](../../../src/trace_worker_bringup.h) 和 [SessionModel](../../../src/trace_model.cpp)：same ready/dynamic registration、身份和 ID 重算、ACK/start barrier、coverage/event、terminal generation、raw/aggregate/幂等与 cleanup。自有 DLL 的 api/apiCandidates/apiModule 是独立字符串，现有契约不是 19-name enum；不能篡改其身份为 timezone 名。
- [BuildFridaWorker.py](../../../tools/BuildFridaWorker.py)：仅拟新增一个编译期内部固定测试变体，输出独立目录与明确 TEST_ONLY manifest/buildId/hash；与 minimal/fault 变体禁止未审计组合。不提供运行期 DLL 路径、API、地址、脚本、profile 选择参数。固定 DLL 描述不会进入默认产物或 dist；默认构建必须通过“不含 probe literal/测试开关/接口”的二进制与参数反例审计。

B 隔离构建保留原 19 项，加 1 个 probe，验证真实 coexistence。host/model 不修改 SessionRequest.profile 校验以接受新公共 profile；test-only 绑定扩展必须在获批条款中明示，不能将 B 输出当正式 tz-core-1 完整报告。内部 host 可输出带 test variant 和 probe 身份的测试记录，不能送入 timezone findings。必须审查编译差异只有固定描述/隔离标识，resolver/生命周期/worker/model 不分叉；若必须另建逻辑才可运行，STOP。

`BindingRegistration`、`ApiBinding`、`TraceEvent` 已有足够的 identity/module/path/address/generation/windows 字段；unresolved placeholder 为 terminal、零窗口，真正加载注册下一 generation。缺失原因可以在内部诊断记录 `module_not_loaded`，公开 FailureCode 不新增不存在的枚举，继续按既有 API_UNAVAILABLE/unresolved/unavailable 表达。**schemaVersion=1、schemaRevision=4 不变；正式 REPORT_CONTRACT 及其 proposal 不需要 diff。** 变更批准 ID/hash 与 A/B/legacy 范围记录在验收 manifest，而非新增 transport/report 字段。

## 5. B 的 REAL_OS 顺序与独立卸载证据

1. unattached fixture 先证明 probe 不存在；附加后的实际 profile ready 再独立核实仍 absent。旧 placeholder unresolved、零窗口，无假事件；UCRT 同时可以真实 present。
2. recording 后 fixture 真加载。相同观察器解析真地址并发 bindingRegistered，host 验证/接纳、ACK 后才装 listener/开窗口。保留真实控制链的接纳/ACK/安装记录；fixture 只据就绪屏障开始调用，不提供预期给产品。一个有界真实 ACK 延迟场景中，fixture 预先约定调用不应被追补为早期覆盖，ACK 后另做准确计数；不向模型注入假消息。
3. 1/7/四线程 N=5 的 calls/returns/TIDs/callers 与真实 raw/aggregate 对照。调用线程退出/汇合、DLL 栈上无执行后，fixture 清空函数指针，释放自己 LoadLibrary 的唯一引用；不循环 FreeLibrary 消耗他人引用，不 pin，不主动卸载 UCRT。
4. **FreeLibrary 成功不单独证明已卸载。** 在同一受控、无并发 reload 区间，fixture 用不增引用的 GetModuleHandleExW（精确路径及必要的 FROM_ADDRESS）和自身模块列表验证旧 image 不存在，再用 VirtualQuery 对旧 base/已记录 image range 做映射交叉检查。观察句柄不传给 FreeLibrary，不使用 PIN。要求旧映像不再映射；地址已重用/结果冲突/无法确认则该卸载场景 BLOCKED，不仅凭 DllMain DETACH、Analyzer onRemoved 或 handle null 判 PASS。记录原路径/hash/base/size、完整检查结果；不执行已卸载指针、不读取失效结构。
5. 与独立卸载事实对照产品 onRemoved → listener 收尾/窗口关闭 → generation terminal 的真实顺序、activeUntil、最后 sequence，验证旧事实不被覆盖。当前 onRemoved/closeBinding 的 detach 是否在实际已卸载地址上安全，必须在 attach 前审查 pinned Frida 对应路径并在小场景验证，尚无安全 PASS。若目标崩溃、业务改变、悬空引用或需改初始化，立即 STOP。
6. 卸载间隔内无 probe binding 有效窗口；reload 后独立取得新模块/导出，观察新 registration/ACK、下一 generation、新 bindingId、新窗口和新 calls。实际地址若相同也按新 ID 处理；地址重用仅实测发生才标 REAL_OS，未发生的同地址反例保留 TEST_SEAM。有效 reload calls 只能归新 ID，旧 listener 不再产生记录；违规旧 ID/迟到 event 拒绝依靠已有共享模型负例补证，不冒充实际产生了坏事件。stop/detach 后继续 heartbeat/正常功能，再自然退出 0。

上述“无悬空引用”是源码/静态审查、共享负例及真实正常生命周期/存活联合支持的有界结论，不能仅凭零崩溃证明所有竞态安全。必须检查未 ACK 即 unload、pending 记录在关闭前后的有序处理、listener/trampoline 的模块引用策略；不能强制释放 backend 引用以使测试通过。若 backend 真正保留 probe 映像，B 仍 BLOCKED。

独立 unload oracle 的 API 依据：[FreeLibrary](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-freelibrary)（引用归零才卸载）、[GetModuleHandleExW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexw)（UNCHANGED_REFCOUNT/PIN 及并发风险）、[VirtualQuery](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery)（映射信息交叉检查）。这些文档依据不是已执行的 oracle。

## 6. 插桩引入模块的如实表达

A 的 fixture 独立记录 attach 前、profile ready 后、stop 后模块快照；manifest 区分 fixture 主动加载、backend 启动期间新增和来源无法确认。特定 UCRT 的 backend 启动依赖判断引用已有 imports/startup/诊断证据，不把整个模块差集都推断为确定因果。差集是测试 provenance，不新增产品任意模块采集接口或公开 schema 字段。

模块存在/注册 resolved 仅证明可解析性，窗口证明观察时段，entry 才证明该入口在窗口执行；均不自动证明 fixture/应用业务调用、系统默认时区依赖或完整算法。按明确 fixture callsite/caller 对照 oracle，真实内部嵌套另保留；backend 自用调用按已有 suppression/loss 语义处理，unknown caller 不猜业务来源。

继续使用既有 INSTRUMENTED_TRACE、STARTUP_ACTIVITY_NOT_CAPTURED、TRACE_WINDOW_LIMITED、TRACE_PROFILE_LIMITED 限制，并在证据/限制说明写清“backend 可在 profile bootstrap 前引入 UCRT；模块存在不证明应用调用，pre-ready 行为未被完整追踪”。不伪造 attach 前 coverage，不把零 event 解释为从未调用；B 测试事件不生成 timezone 正面 finding。

## 7. 批准后需重跑的门禁与可保留证据

| 内容 | 处理 |
|---|---|
| N2/N3A/N3B/N4、PB 八项历史 PASS；原 N5 PASS/FAIL/BLOCKED；冻结原始数据 | 保持对应旧 hash 的历史结论，不全套重跑、不重标新构建 PASS |
| source/toolchain/policy locks、native helpers/agents | 不改 pinned Frida/GLib/source/SDK/native init。校验实际复用资产 hash/provenance；未变可复用历史证明。若资产缺失重建，须新增 hash/audit，不能复制未知产物 |
| shared resolver/profile/context、agent、worker、host/model 修改 | focused 正反例及受影响 normalized/core/runtime/bring-up/caller/aggregate/identity-linkage 回归；尤其 missing/no-window、ACK 顺序、闭合和旧 ID 拒绝，不执行 N6 扩展 |
| production 与 TEST_ONLY 变体、新 fixture EXE/DLL | 各自 source/compiled script/binary hash、PE/exports/imports/dependencies、ABI、notice/license 影响核对；worker/helper 无目标 policy 检查、无测试入口泄露；增量审计后重新 pre-attach gate |
| 新构建安全与最小运行链 | 小 x64 → 小 x86 smoke；身份/ACK/entry/stop/cleanup/target survival；fixture 配对业务返回/输出/错误状态。不得把旧 smoke 赋给新 hash |
| A/B 全量 | A 九+十全矩阵、线程/context/caller/exports；B 双架构真正卸载/reload/空档/新 IDs。所有新增场景独立 oracle、逐 case evidence/type/hash，legacy 缺口并列 |
| threshold | 唯一 V03-S1.2-N4-20260929-01；SHA256 ad3d2558f42021733211773897d5b625d90d9f676ef33531bc6b802e64b312e2。重测仅在改动实际影响相应预算时；不重冻结、不放宽，预算超限仍失败 |
| N8/N9/N10/N12 | 只记录未来消费的验收依据/缺口；不提前完成或重新跑整个 final regression；N6 NOT_STARTED |

批准后的有界顺序：冻结 probe/ABI/卸载 oracle及共享接缝设计 → focused tests/实现 → 构建默认与隔离变体 → 增量 policy/binary/provenance audit → pre-attach gate → 小 x64/x86 → B lifecycle → A full profile与必要回归 → 新证据/新依据收口。实现与测试授权须由用户下一条明确决定；本轮不执行此链。

## 8. 与修改 Frida/GLib 初始化路线的代价比较

| 路线 | 主要代价与不确定性 |
|---|---|
| A/B 局部验收补充 | 增加双架构 fixture DLL、编译隔离和共享性审计、真实卸载 oracle与另一组矩阵；产品19项范围和 pinned native 来源不变。永久失去本环境下系统 UCRT 自身完整 lifecycle 的真实证明，必须接受并持续公开该缺口。B 的 detach/refcount/race 可行性仍待审查/实测 |
| 修改 Frida/GLib 初始化/transport | 可能恢复 UCRT absent 的前提，但当前没有批准或证明可行的方案；需重新设计必需 GDBus/type/network 初始化，更新 source/SDK/patch/provenance/license、loader-lock/TLS/constructor 安全审计，两位数 native 构建及受影响政策/bring-up/稳定性回归。代价更广，也不能保证系统 UCRT 可真正卸载 |

推荐提交 A/B 作为**有限覆盖损失的显式选择**，不宣称与原要求等价，也不以它绕过安全审查。待批准项是：接受系统 UCRT lifecycle 缺口；允许上述固定 TEST_ONLY 描述扩展；采用 A/B 全 PASS 加 legacy 保留的限定收口依据。不得默认采用。

## 9. 最小 proposed diff 与停止线

[proposed.diff](proposed.diff) 仅向实施规格 §6、Acceptance matrix 后及 Execution Plan N5 依赖说明插入局部补充，保留原19项、原TR行、原工作包和历史状态；无 REPORT_CONTRACT、schema、阈值或原 evidence diff。不重新生成计划。若批准，文档补充及本提案须记录批准日期/hash；当前未应用。Implementation status/handoff 的执行入口只在批准后追加依据，当前 BLOCKED/N6 状态不变。

若拒绝或未批准，原 S1.2 要求继续有效且 N5 BLOCKED。若批准但 B 不能复用同一路径、真实 unload 无法独立确认、必测失败需扩大范围或改变安全/阈值/契约，仍 STOP。即使批准，A/B 尚未执行不能记 PASS。本轮只保存提案、未应用 diff 和审查完整性记录，等待用户对此项局部变更明确决定。
