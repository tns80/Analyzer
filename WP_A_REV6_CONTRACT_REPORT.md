# V0.4 WP-A
PASS

仅 DERIVED BASELINE + REVISION6 CONTRACT FOUNDATION。未进入 WP-B/M1。
WP-A PASS != M1 PASS != Detours feasibility PASS != V0.4 COMPLETE。
A01–A15 全部 NOT_RUN；commit = NONE；push = NONE。

## 1. V0.3 frozen identity verification

Analyzer V0.3 COMPLETE UNDER V03-CAP-R3 保持原义，没有重新认证。
原路径：C:/Users/a6044/Documents/ChatGPT/Analyzer-Handoff。

| 对象 | 只读核验的实际 SHA256 |
|---|---|
| Analyzer | 29a2bcbc57e9c6887724d52b6a9137e0755f98ada17100e4fcee75abf9fdfc00 |
| Final source input set | b282a4a244ed629132bccddfb11df6e74b3a2a10f18f4a8831ada596950d0320 |
| V0.3 ZIP | 66c2811e5fda1fd2c9fd1f056df0ec292d305011e9bb2e7bde0b0e2f9504de5a |

SOURCE_INPUT_MANIFEST来源：
artifacts/v0.3/wp-c-rc-20261005-204121/inputs/start-manifest.json。
Manifest实际SHA256：56ce6147ee52b358e03280e9862372f3f879487670074ae361ddc83f86dab024。
74项当前输入及冻结inputs/source快照逐项匹配；集合摘要由实际sourceInputs的canonical JSON计算。

## 2. Independent V0.4 baseline

新路径：C:/Users/a6044/Documents/ChatGPT/Analyzer-V0.4。
建立前目录不存在；本地无网络clone --no-hardlinks --no-checkout，
再source-only sparse checkout、74项冻结overlay；未使用worktree。
.git独立、无objects alternates，没有检出原artifacts/evidence/build/dist或发行EXE/ZIP。
Git历史对象保存anchor；纯HEAD不冒充最终发行源码。

[V0.4_BASELINE_MANIFEST.json](V0.4_BASELINE_MANIFEST.json)记录原/新路径、逐文件冻结来源/hash、
26项pure-HEAD差异、7项anchor-untracked输入、保护证明和WP-A派生身份。
最终input set之外的HEAD文件仍明确属于HEAD基底，不冒充已核验final inputs。

## 3. Git/source state

branch = v0.3-s1.2
HEAD = 91e37f4e64eed624d45f1def983ca2ec5b7f7e32
staged = EMPTY
working tree = DIRTY（冻结overlay + WP-A合同/代码/测试/报告）
commit = NONE
push = NONE

Actual status见wp-a-evidence/final-git-state.json。
[最终审计](wp-a-evidence/wp-a-final-audit.json)记录当前source/test/docs/binary身份。
WP-A source input set SHA256：8a541ee6699e52209c1bea26bfcac2509794e4b5c59f55088017d5271ddd5ca6。

## 4. Changed files

相对已验证derived baseline，新副本的74项冻结输入中只有3项因WP-A改变：
CMakeLists.txt、src/main.cpp、tools/trace_report_validate.cpp。
旧collector、revision5 capability validator、旧trace validator、旧schema、s:/r:算法文件hash不变。

本轮新增/修订：

- CMakeLists.txt
- README.md
- V0.4_ACCEPTANCE_MAPPING.json
- V0.4_DETOURS_PLAN.md
- V0.4_REVISION6_CONTRACT.md
- schema/report-revision6.schema.json
- src/main.cpp
- src/rev6_contract.cpp
- src/rev6_contract.h
- tests/rev6-contract/CMakeLists.txt
- tests/rev6_contract_tests.cpp
- tools/CheckRev6Schema.py
- tools/GenerateRev6Schema.py
- tools/RunRev6OfflineValidation.py
- tools/VerifyV03Protection.py
- tools/trace_report_validate.cpp

此外保存本报告、baseline/current Git状态和独立WP-A证据。
历史dirty overlay与本轮修改分开记录；原V0.3文件不修改。

## 5. Revision6 capability list

完整字段、ownership/outputPaths、状态/origin：
[V0.4_REVISION6_CONTRACT.md](V0.4_REVISION6_CONTRACT.md)。

| # | id | source | provider |
|---|---|---|---|
| 1 | static.file_identity | static | builtin |
| 2 | static.pe_imports | static | builtin |
| 3 | static.version_metadata | static | builtin |
| 4 | static.companion_metadata | static | builtin |
| 5 | derived.timezone_hints | derived | builtin |
| 6 | runtime.process_snapshot | runtime | toolhelp_snapshot |
| 7 | runtime.module_snapshot | runtime | toolhelp_snapshot |
| 8 | derived.static_runtime_correlation | derived | builtin |
| 9 | runtime.timezone_api_observation | trace | detours |
| 10 | trace.registry | trace | null |

恰好10项、固定顺序；无trace.detours。
B继任旧功能，revision5 trace.frida_native/provider=frida历史原义不变。
Registry固定NOT_IMPLEMENTED/requested=false/NOT_REQUESTED/NONE/count0/paths[]。
B拥有launch identity及每条retained API Evidence，最大1025；refs不重复计数。

## 6. Requested matrix

S=前五项（四static + derived.timezone_hints），R=两snapshot，A=correlation，B=behavioral。

| 入口及selector | requested |
|---|---|
| analyze EXE | S |
| observe --pid | R |
| observe --exe，with/without --pid | S+R+A |
| observe --baseline，with/without --pid | S+R+A |
| trace --pid | R+B |
| trace --exe，with/without --pid | S+R+A+B |
| trace --baseline，with/without --pid | S+R+A+B |
| run --exe --end-target | S+R+A+B |

Registry始终不请求。input=pid要求explicit PID selector。
未请求B时NOT_REQUESTED/NONE/count0/paths[]；availability不降低analyze/observe。
本foundation默认为UNAVAILABLE；未来backend-eligible release可为AVAILABLE。

## 7. Run status/exit matrix

run只有offline合同模型，没有launch实现；foundation不是production candidate。
L沿用可靠static PE/import/file basis或runtime process_presence；launch t:Evidence不独立建立L。

| 条件 | 有L | 无L | gap退出 |
|---|---|---|---|
| B UNAVAILABLE/FAILED/PARTIAL、loss或window/cleanup不足 | partial | failed | 8 |
| requested全部COMPLETE且无fatal错误 | complete | failed，不冒充complete | 正常0 |
| 更高优先级错误 | partial | failed | 保留其code |

B COMPLETE可有正事件，也可完整可信零事件有限检查；不证明应用从不使用timezone。
analysis.exitFacts/exitCode冻结，首个命中类别：
argument2 → input/admission/identity/selection 3/4/7 →
internal/producer实现/validator defect5 → actual output/export6 →
ordinary Observer failure7 → behavioral source/window gap8 → otherwise0。
8不覆盖identity7、internal5、output6。
普通producer source FAILED是gap；implementation exception是internal5。
可靠basic partial可保持partial0；实际普通Observer失败保留7 where applicable。
fatal错误纳入顶层状态，不能隐藏于complete。

## 8. Legacy trace semantics

不launch，不恢复Frida，不创建instrumentation。
保留旧基本采集后投影revision6；B requested/UNAVAILABLE/UNAVAILABLE/NONE/count0，
reason BEHAVIORAL_OBSERVATION_REQUIRES_RUN。
有L→partial8，无L→failed8；identity/internal/output优先级保留。
无实际session/READY/window/zero-call/cleanup-success伪造。

## 9. BehavioralObservation structure

schemaVersion1/schemaRevision6/analyzerVersion0.4.0。
闭合字段status/session/backend/profile/process/window/events/loss/findings/cleanup。
not_run/unavailable无实际session/backend/process/window/loss，events/findings空，cleanup not_run。
支持READY/OPEN/CLOSE、complete/incomplete、partial/failed、loss/drop及confirmed/unconfirmed。
analyze/observe/legacy trace公开AnalysisReport接线为revision6；
run仅合同API，本任务未实现采集入口。
完整结构见schema/report-revision6.schema.json及合同；没有Detours SDK/runtime对象。

## 10. Evidence/ref model

launch：trace/process_identity_verified/retained_launch_handle_query。
API：trace/api_entry_observed/function_entry_interception。
PID+creation字符串+image path/hash关系；不靠PID。
事件匹配process/session/backend/window、API ID/name/profile、sequence/QPC边界。
每条event唯一API Evidence，引用可靠launch identity；hash/ref/重复/孤立拒绝。
t:使用现有canonical JSON+SHA机制；s:/r:算法和历史值不变。
静态评分、timezoneSourceEvidence、Observer原事实不回写。
本轮positive模型都是SYNTHETIC/OFFLINE，不是实际runtime采集。

## 11. Window/loss/cleanup model

完整须身份/profile/READY/OPEN/CLOSE/drain/counters/no-loss/quiescence/inflight0/cleanup可信。
unknown/unconfirmed不能complete/lossless/clean。
zero只有B COMPLETE且窗口可信才not_observed_in_window；
FAILED/PARTIAL/lossy/incomplete zero保持unknown。
已验证positive prefix保留observed，不清除真实前缀。

loss闭合produced/consumed/retained/droppedKnown/queueLoss/contentionLoss/discardedKnown/lossUnknown，
checked uint64 sums，retained与events相等。
cleanup confirmed要求targetExited/resourcesReleased都确认；终止request不代表已退出。

64KiB、256×96-byte、1024 events、8MiB additions、16KiB terminal冻结。
byte sink无facts复制计费，并与实际canonical serializer字节独立对照；
可变findings refs计normal，固定状态/window/loss/cleanup及bounded B row计terminal。
仅证明有界表示，不证明真实queue/transport/timing/residency。

## 12. Four-API profile contract

最终固定ID0 GetLocalTime、ID1 GetTimeZoneInformation、
ID2 GetDynamicTimeZoneInformation、ID3 SystemTimeToTzSpecificLocalTime。
未来M1只ID0；不能runtime arbitrary API list。
前三项system_default_requested；
第四项null→system_default_requested，non-null→explicit_argument。
只记录nullness，不读SYSTEMTIME/TIME_ZONE_INFORMATION/DYNAMIC_TIME_ZONE_INFORMATION或调用方指针内容。
entry不推断API成功、具体timezone value或业务采用。

## 13. A01–A15 acceptance mapping

[V0.4_ACCEPTANCE_MAPPING.json](V0.4_ACCEPTANCE_MAPPING.json)固定15项mandatory，当前全部NOT_RUN。
WP-A A–Q组件测试不抵扣任何runtime ID。

A15：至少一个本地普通、非fixture、非保护、当前权限可运行x64 EXE，
在最终production candidate实际完成选择→controlled launch→READY/可靠identity→
window→normal behavior→close/drain→natural/controlled end→cleanup。
不要求正向timezone event；完整可信零窗口允许有限not_observed。
额外普通应用OPTIONAL；不建立商业应用矩阵。

## 14. Revision isolation

rev6显式分派，rev4/5保留原validator；代表性合法/非法语义保持。
旧validator/schema实际hash不变，新字段/provider/neutral capability不套入旧revision。
这里是定向兼容验证，不是V0.3 recertification。
baseline仍revision2-only，revision5/6拒绝，unknown report revision拒绝。
历史FAIL/BLOCKED/UNKNOWN保留原义。

## 15. Exact component tests

实际Windows x64 / MSVC19.44.35229.0 / SDK10.0.26100.0 / CMake4.4.3。
BUILD_TESTING=OFF、ANALYZER_ACCEPTANCE=OFF，仅REV6_COMPONENT_TESTS=ON；
未配置/构建/运行旧fixture或campaign。

- C++：7用例组、241断言、errors0/failures0；wp-a-evidence/component-final.xml。
- Schema：62 offline向量PASS；wp-a-evidence/schema-final-strict.json。
  无下载依赖；仅审计有限词汇检查器，自检/未知keyword拒绝，
  不声称通用Draft7 engine或完整meta-schema认证。
- 当前offline validator：66向量PASS；wp-a-evidence/offline-validator-final-result.json。
  包括62模型、duplicate-key parser、unknown revision、原路径rev4/5代表报告。

覆盖A–Q：valid四入口模型、positive/zero/prefix、negative拒绝、capability
数量/顺序/source/provider/requested/origin、Evidence/ref/session/identity、
profile/API/extra pointer fields、loss/incomplete、baseline2/5/6、unknown revision。
补充failed-zero unknown、snapshot root、null argument、selector、exit优先级和实际字节对照。

| Foundation binary | 实际SHA256 |
|---|---|
| build\wp-a-rev6-02\Release\analyzer.exe | aad87401cf789e87c95abbf9596290041f9750129eb4e18d637f4a1b3fbb08e4 |
| build\wp-a-rev6-02\Release\trace_report_validate.exe | 1b49a9a49660b6c2ea157ca2eb00cd50b64ffbe6bd0873306a6a8d759bab2c05 |
| build\wp-a-rev6-02\tests\rev6-contract\Release\wp_a_rev6_tests.exe | 1dc1972053dcaa66686a0fde68424cdf8d857f992751f77533ced9a658d21d1a |

均为WP-A foundation产物，不是Detours production candidate。
configure-01/02、build-01..06、首轮/修复轮component和schema结果保留。

## 16. First failures/fixes

- configure-01 FAIL：test子项目改变CMAKE_SOURCE_DIR，旧dependency hash路径错误；
  改为派生仓库root配置，configure-02 PASS。
- component-01：2 exception、0 assertion failure，原XML/模型保留。
  PID-only模型残留已移除static事实引用，修正为runtime-only基础；
  1024-event模型把可变findings refs错计terminal，改为实际normal/terminal分区。
- failed-zero/window-integrity/snapshot/selector及字节计费以同范围反例收敛；
  最终241断言通过，无未解决WP-A合同矛盾。
- 工具写入脚本的Windows命令长度/引号问题发生在写入前，分段/literal修复；
  不当作backend/runtime失败，未影响V0.3。
- finite schema checker修正boolean/number const区分，strict final62向量及自检PASS。

首轮失败没有回填PASS或删除。

## 17. NOT_RUN runtime work

Detours download/install/build、instrumentation DLL、controller/target launch、
shared mapping/queue实现、hook/injection、API捕获/返回保真、实际READY/window/cleanup、
M1 oracle、ordinary EXE A15全部NOT_RUN。
无Registry/x86/child/attach/Frida工作，未自动进入WP-B。
synthetic PASS不证明Detours feasible、M1 PASS或V0.4 usable。

## 18. V0.3 protection proof

[保护结果](wp-a-evidence/v03-protection-result.json)：
68,988 regular-file/reparse项，前后全量普通文件SHA256/size/mtime及reparse metadata，
changedEntries=0；Git branch/HEAD/status/staged一致。
包含原.git、source、evidence/build/dist；不遍历reparse目标，access times不作零I/O声明。
before/after快照及hash见baseline manifest。
所有mutating操作指向新目录，原production input初始化74/74匹配；
本轮只有新副本3个冻结input按授权改变，原路径无改写。

## 19. WP-A final verdict

WP-A = PASS。15退出条件闭合：
独立baseline、原路径保护、10 capabilities、四入口requested、run状态/退出优先级、
legacy/Registry、behavioral Evidence refs/window/loss/cleanup、四API、
schema/validator、revision isolation、baseline2-only、A01–A15固定、
runtime不误称PASS、无未解决合同矛盾。

WP-A PASS != M1 PASS != Detours feasibility PASS != V0.4 COMPLETE。

commit = NONE
push = NONE

STOP。WP-B/M1须另行明确授权。
