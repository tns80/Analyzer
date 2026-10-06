> **Current approved contract: V03-CAP-R3 (2026-10-06).** See the appended V03-CAP-R3 section. Earlier sections and results retain their original revision/scope semantics; current authorization is WP-A and the first WP-B trace-disabled slice only, with no native execution or commit/push.

# AnalysisReport — R2 数据契约

> 当前已实现：Analyzer 0.2.0 / schemaVersion 1 revision 3 / ruleset 0.1-r2。第 1–13 节保存 V0.1 revision2 静态契约，末节是 V0.2 扩展；Runtime 详细结构委托 V0.2_IMPLEMENTATION_SPEC.md，实际证据见 V0.2_COMPLETION_REPORT.md。两层按适用模式阅读，不把旧静态常量套用到整个 V0.2 产品。

## 1. 契约状态与版本

R2 最初基于最小 JSON 示例提出契约。现已有三份 V0.1 revision2 用户基线、V0.2 revision3 实际输出与源码；应以这些已审计事实核对兼容性，不再视为尚未实现的草案。

V0.1 已实现常量（V0.2 变化见末节）：

| 字段 | V0.1 R2 值 | 含义 |
|---|---|---|
| schemaVersion | 整数 `1` | 主版本 |
| schemaRevision | 整数 `2` | V0.1 静态结构修订 |
| analyzerVersion | 实际构建版本，目标 `0.1.0` | 软件版本，不是文档审查版本 |
| rulesetVersion | `0.1-r2` | 已冻结的启发式规则版本 |

M0 若发现已发布的 schemaVersion=1 消费者，必须核对新增枚举和字段的兼容性。不能仅增加 schemaRevision 就把破坏性变更称为兼容；必要时另行批准主版本升级。

## 2. 通用约定

- JSON 使用 UTF-8，无 BOM；键名大小写固定。
- 未知可空数据用 `null`，不用空字符串冒充已知值；集合无成员用 `[]`。
- 状态使用指定小写枚举，不混用 UNKNOWN、NONE、likely、false 等临时表达。
- 时间统一为 UTC RFC 3339 字符串，例 `2026-09-26T03:00:00.000Z`。时间精度与原数据能力相符，不凭空补充准确性。
- 文件大小、计数、机器类型使用整数；confidence 是有限数值 `[0,1]`，不能 NaN。
- DLL 名以 ASCII 小写做匹配，保留原名用于展示；函数名保持原始大小写，按完整名称精确匹配。
- 文件操作使用 Windows Unicode 路径。显示归一化不得改变实际打开对象。
- 输出字符串需合法转义；终端摘要不得直接输出嵌入的控制字符。损坏资源文字无法合法编码时用 null 和诊断，不静默改写为另一条路径或事实。
- 顶层未知扩展字段可由同主版本读取方忽略；已知字段遇到未知枚举必须降级为不可解释，不能误当成“没有”。

## 3. 顶层必需字段

原有十项字段全部保留，新增完成度和审计信息：

| 字段 | 类型 | 要求 |
|---|---|---|
| schemaVersion / schemaRevision | integer | 见第 1 节 |
| analyzerVersion / rulesetVersion | string | 精确版本 |
| application | object | 文件身份；失败时部分字段可 null |
| capabilities | object | 产品支持能力，不代表本次执行成功 |
| analysis | object | 本次模式、状态、时间和各步骤结果 |
| framework | object | 候选、分数、证据和混合结果 |
| processModel | object | V0.1 固定 `{ "type": "unknown" }` |
| timezoneSources | object | V0.1 仅 unknown / possible |
| timezoneSourceEvidence | object | 与五种来源对应的证据 ID 数组 |
| recommendedAdapters | array | V0.1 必须 `[]` |
| evidence | array | 直接静态证据 |
| staticAnalysis | object | PE、导入和目录探测事实 |
| diagnostics | array | 结构化诊断 |
| limitations | array of string | 限制代码，不能省略静态边界 |

错误报告也使用同一封套。无法读取的数值/字符串字段为 null，架构/格式等有 unknown 枚举的字段使用 unknown；相关步骤 not_run。集合可为空，但必须由步骤状态说明没有执行，不能编造一个“正常应用”来满足格式。

静态 analyze 的 failed 报告保留已可靠读到的文件/解析事实和诊断，但 framework 顶层重置为 unknown、components=[]、candidates=[]，timezoneSources 均 unknown、来源证据数组均为空，recommendedAdapters=[]。这避免失败结果继续驱动推断。尚未取得完整主文件 hash 时不生成 Evidence ID，只写 diagnostics。

## 4. ApplicationInfo

原有字段：

`path, name, sha256, fileVersion, productName, companyName, architecture, fileSize, lastWriteTime`

补充：

| 字段 | 类型 | 语义 |
|---|---|---|
| requestedPath | string | 用户传入路径 |
| path | string or null | 规范化后实际目标路径，成功时必有 |
| sha256 | string or null | 实际分析文件完整字节的 SHA-256，64 位小写十六进制 |
| architecture | string | PE Machine 映射，不代表运行进程位数 |
| runtimeArchitecture | string | V0.1 恒为 `unknown` |
| identityStatus | string | `checked / changed / unavailable` |
| metadataProvenance | string or null | V0.1 采用 `windows_version_api`，未查询成功则 null |
| metadataLanguage | string or null | 实际选择的版本资源语言/代码页标识 |

architecture 枚举：`x86 / x64 / arm64 / arm64ec / arm64x / unknown`。ARM 类型只承诺读出相应头信息；不等于这些平台上的原生运行支持。

主 EXE 的 hash、PE 与导入须来自同一稳定读取对象。版本 API 可能按路径及资源机制取值，因此必须注明来源并校验身份，不称其必然来自同一字节切片。

.NET AnyCPU 等情况仍输出 PE 壳的 architecture，同时保持 runtimeArchitecture=unknown，不推算未来进程位数。

## 5. 能力与执行状态

V0.1 产品的 capabilities 固定为（V0.2 产品即使 static-only 也按末节使用 runtimeAnalysis=true）：

```json
{
  "staticAnalysis": true,
  "runtimeAnalysis": false,
  "apiTrace": false,
  "registryTrace": false
}
```

analysis 必含：

| 字段 | 枚举/类型 |
|---|---|
| mode | `static` |
| status | `complete / partial / failed` |
| startedAt | UTC 时间 |
| durationMs | 非负整数 |
| stageStatus | 下列固定步骤到状态的映射 |

stageStatus 的步骤：`fileIdentity, peHeaders, imports, versionMetadata, directorySignatures`。

步骤状态：`complete / partial / failed / not_applicable / not_supported / not_run`。

整体状态归并：

- 主输入、身份/hash、必需 PE 结构或普通导入结构致命失败 → failed。
- 核心成功，但可恢复元数据错误、目录访问不全、资源上限中断等 → partial。
- 当前 V0.1 已承诺任务均完成 → complete。
- 文件没有版本资源、没有普通导入、允许路径不存在，是正常情况，不自动等于 partial。
- 明确延期的延迟导入、依赖遍历，不让所有报告天然变为 partial；它们必须进入 limitations。

**complete 只代表完成本版本承诺的静态工作，不代表已完成应用行为分析。**

## 6. StaticAnalysis

### 6.1 pe

至少包含：

`machine`（整数）、`format`（PE32 / PE32+ / unknown）、`characteristics`（整数）、`isDll`（布尔或 null）、`clrHeaderStatus`。

clrHeaderStatus：`present / absent / invalid / not_assessed`。present 仅表示通过本版本结构校验的 CLR 头，不是执行过托管代码的证明。

读取到 CLR flags 时按整数保留；不要求 V0.1 推导 AnyCPU 的最终运行模式。

### 6.2 imports

```text
normal:
  status: 步骤状态
  modules:
    - dll: 归一化 DLL 名
      originalDll: 原名
      symbols:
        - name: 名字或 null
          ordinal: 序号或 null
delay:
  status: not_supported
  directoryPresent: true / false / null
```

每个 symbol 恰好 name、ordinal 其中一个非 null。按 DLL 和符号稳定排序、去重。序号导入不能猜函数名；不加载系统 DLL 或配套 DLL 来解析序号。

normal 没有导入时 modules=[] 且 status=complete。解析未完成时不能把已读到的部分称为完整列表。

API 相关证据引用实际 DLL 和完整函数名，不把缺席解释成运行时未使用。不解析延迟导入的具体条目；仅在已校验的数据目录中报告是否声明了延迟导入目录。

### 6.3 directory

字段：

| 字段 | 类型/语义 |
|---|---|
| root | 目标 EXE 目录 |
| strategy | `fixed_probes` |
| status | 步骤状态 |
| plannedProbeCount | 去重后的计划路径数 |
| attemptedProbeCount | 实际尝试数 |
| probes | 每个计划探测路径的结果，含未执行项 |

每个 probe：`relativePath, state, fileSize, lastWriteTime, reasonCode`。

state：`present_file / present_directory / absent / skipped / error / not_run`。

仅普通、非空文件可贡献“文件名签名”分数。目录名、零字节占位文件、跳过与错误不能贡献正面分数。访问拒绝不是 absent。

探测只记录元数据，不证明 DLL 内容身份；不会解包，也不会枚举整个目录。支持的固定路径以实现规格为准。

## 7. Evidence

保留原字段：

`id, source, category, key, value, confidence, detail`

增加：

`method, artifact, locator`

约定：

- source 在 V0.1 必须为 static。
- method 为 `pe_header / pe_import / directory_metadata / version_resource`。
- artifact 为 `<target>` 或固定探测路径的标准相对名称。
- locator 为可定位到字段/导入/路径的稳定字符串，不使用随机 ID。
- category 使用 `framework / timezone / import / metadata`。
- value 必须表达实际观察内容，不能只写“Electron=true”而无直接依据。
- confidence=1.0 仅表示该事实成功读取，例如“这个导入确实存在”；它不代表框架正确率。
- 推断的置信度放在 framework，不能伪装成直接事实。

已实现的静态稳定 ID 算法：

```text
"s:" + SHA256(
  canonical_json([
    application.sha256,
    method,
    artifact,
    locator,
    value
  ])
)
```

canonical_json：UTF-8、无额外空白、对象键按 Unicode 码点字典序排序、数组保持约定顺序。字符串只执行 JSON 必需转义，非 ASCII 字符保留 UTF-8，不做 Unicode 规范化；整数十进制且不带多余前导零，布尔/null 使用 JSON 小写。V0.1 的参与 ID 的 value 不使用浮点数，避免 locale 与小数表示差异。

目录证据的 value 包含探测到的文件大小和最后写入时间；这让相关元数据变化能改变证据身份，但仍不是配套文件内容 hash。

ID 不包含运行时间、随机数、绝对安装根路径、detail 文案、分数或规则版本。相同观察输入的 ID 稳定；跨未知实现的历史 ID 不承诺天然一致。

missing、skipped、error 保存在 probe/status/diagnostics 中，不生成“框架不存在”的否定证据。

## 8. Framework

字段：

| 字段 | 语义 |
|---|---|
| type | `unknown / electron / chromium / qt / dotnet / java / mixed` |
| confidence | 规则归并分数 |
| confidenceLevel | `unknown / low / medium / high` |
| scoreMeaning | 固定 `heuristic_not_probability` |
| evidenceIds | 支撑顶层结果的证据 |
| components | 已达选择阈值且去除父子重复的候选名称 |
| candidates | 所有非零候选及其评分明细 |

每个 candidate 至少：`type, confidence, confidenceLevel, evidenceIds, scoreBreakdown`。

每个 scoreBreakdown：`ruleId, group, rawPoints, effectivePoints, evidenceIds`。相关证据同组限额，不能通过重复文件或重复导入无限加分。

具体权重、阈值、父子候选关系及 mixed 算法在实现规格第 9 节定义，本文不维护第二套算法。

顶层 unknown 时 confidence=0，components=[]，evidenceIds=[]；弱线索仍保留在 candidates 与 evidence 内，不丢失。

## 9. TimezoneSources

保留五个键：`win32Api, registry, icu, java, node`。

V0.1 值仅允许：

- unknown：尚不能从当前静态证据给出相关提示。
- possible：有公开规则支持的静态线索，尚未证明实际执行或默认时区来源。

不得输出 none、observed、verified、guaranteed、likely。未来新语义须通过相应版本契约审批。

timezoneSourceEvidence 对应五个证据 ID 数组。possible 必须有非空支撑。registry 在 V0.1 恒 unknown、数组为空；通用注册表导入单独保存在 import 证据中。

推荐适配器始终为空。不能用“可能存在 Win32 路径”生成具体适配操作。

## 10. Diagnostics 与限制

diagnostic 字段：

`code, severity, stage, message, nativeError`

severity：`info / warning / error`。nativeError 为实际 Windows/解析错误值或 null；没有读取到时不得填写猜测的系统错误码。

至少固定以下限制代码及摘要解释：

| 代码 | 解释 |
|---|---|
| STATIC_ONLY | 没有运行或观察目标 |
| NO_DELAY_IMPORT_PARSING | 没有解析延迟导入条目 |
| NO_DEPENDENCY_TRAVERSAL | 只解析主 EXE 导入，不递归配套 DLL |
| DYNAMIC_RESOLUTION_NOT_EXCLUDED | 导入表缺席不排除动态解析 |
| FILENAME_SIGNATURES_NOT_AUTHENTICATION | 配套文件名不证明框架真实性或归属 |
| DIRECTORY_METADATA_NOT_SNAPSHOT | 有限元数据不是整个安装包的一致内容快照 |
| TIMEZONE_USAGE_NOT_VERIFIED | 没有验证实际时区读取或适配效果 |
| REPORT_CONTAINS_LOCAL_PATHS | 分享报告需注意本地信息 |

诊断可追加具体细节；固定限制不应被 verbose 开关隐藏。

## 11. 确定性

相同主 EXE 字节、相同固定路径元数据、相同工具/规则版本及同一元数据语言选择下，核心结果必须一致。

允许变化：analysis.startedAt、durationMs、运行环境记录；不允许它们影响 evidence ID、评分和选择。

不要求不同 Windows 资源环境得到相同版本文案；metadataProvenance 与 metadataLanguage 必须可解释差异。

若只改变安装绝对根路径，证据 ID 不应仅因此变化；但与 EXE 文件名相关的 sidecar 探测可能随重命名改变，这是实际输入变化。

## 12. 导出与失败封套

--json：stdout 仅含一个 JSON 对象和末尾换行；诊断文本去 stderr。

静态 analyze 正常分析和可恢复 partial 可以导出报告。致命静态分析失败时，--json 仍尽力输出 failed 封套；--output 不提交报告文件。observe 的导出规则见末节，不能把本段当作所有 CLI 模式的统一失败策略。

输出文件写入失败是交付失败，使用 CLI 的输出错误码；不把分析内容本身改写成“未识别框架”。同一调用同时 --json 和 --output 时，若文件提交失败，stdout 不输出成功 JSON，stderr 报错。

文本摘要与 JSON 必须从同一个 AnalysisReport 生成，不允许两套判断逻辑。

## 13. 后续兼容规则

新增证据不能删除旧事实。运行观察不能无说明覆盖静态字段；未来以明确来源和会话区分。

新增字段优先保持可选/默认行为；改变既有字段类型、语义或消费者无法处理的枚举，需版本评估。原文“稳定 schema”是目标，不是拒绝合理迁移的理由。

## V0.2 revision 3 向后兼容扩展（当前实现基线）
V0.1 revision 2 部分继续定义原静态字段。新增完整契约见 V0.2_IMPLEMENTATION_SPEC.md 的“报告契约”“对比与基线输入”。静态原 Evidence 使用原结构；runtime Evidence 使用 source-discriminated 联合结构，不能用静态事实必需键去解释 runtime 记录。新消费者先检查 source，旧消费者遇未知 source 忽略并保留。

| 原字段 | 扩展原因/新行为 | 兼容影响/迁移 |
|---|---|---|
| schemaRevision=2 | 增量字段/模式，改 3，schemaVersion 仍 1 | 读取器接受新增 revision；原字段含义不改 |
| analyzerVersion=0.1.0 | 实际二进制 0.2.0 | 仅产品版本元数据变化 |
| capabilities.runtimeAnalysis=false | 产品支持 observer，改 true | capability 不等于执行；检查 runtimeObservation.status |
| application.runtimeArchitecture=unknown | 已验证运行 root 可填 x86/x64/arm64 | architecture 仍静态，未运行保持 unknown |
| analysis.mode=static | observe 增加 runtime_observation/static_runtime | analyze 保持 static |
| analysis.stageStatus | observe 收尾时加 runtimeObservation；static-only 仍仅原五步骤 | 原五静态步骤语义不变；未执行观察查看 runtimeObservation.status=not_run |
| evidence source=static | 追加 source=runtime 的联合类型 | 静态原条目/ID/引用原样保存；消费者按 source 分支 |
| 无运行数据 | 增加 runtimeObservation、staticBaseline | 老读取器忽略新字段；无删除或重命名 |

静态规则版本/框架分数/时区提示不因模块存在改变。RuntimeEvent 仅 process_observed/module_observed；不称事件发生时刻或 API usage。未知、拒绝访问、退出、未观察到均不可解释为 NONE/不存在。完整基线嵌入保留其原 metadata；顶层执行 metadata 属本次会话。快照空列表不是不存在证明。

### revision3 模式适用范围澄清（按最终源码固化）

- 公共契约由本文定义；RuntimeEvent、Runtime Evidence、runtimeObservation 的完整字段定义委托 V0.2_IMPLEMENTATION_SPEC 的报告契约及末节。不存在已交付的独立 JSON Schema 文件；验证器是代码与测试脚本。
- 静态 analyze 致命失败会重置静态推断；已经取得有效静态报告后的运行观察失败不会清除原 framework/timezoneSources/staticAnalysis/静态 Evidence。此时整体 failed 描述本次观察失败，不否定静态事实；WinRAR 未运行报告是实际例子。基线身份校验失败发生在接纳基线之前，不能伪称已成功合并。
- observe 得到 Result 后允许导出失败报告（包括 --exe 的静态分析失败提前返回），输出仍不覆盖；CLI 参数解析等在 Result 产生前抛出的错误仅输出 stderr，不保证 JSON 封套。analyze 的原输出策略不变。
- comparisons 仅针对已有 import_dll/目录 DLL 静态证据，有正面匹配为 observed_module；无匹配时整个运行会话 complete 才为 not_observed，否则 unknown。早期目标选择/身份失败时 comparisons 可为空，不能据空数组断言不存在。
- cycle.status 实际为 complete/partial；会话另有 not_run/complete/partial/failed。moduleObservations.status 为 complete/partial/access_denied/process_exited。UNKNOWN、NOT_OBSERVED 等大写值是诊断 code，不是可随意填到任何 status 字段的统一枚举。


## V0.3 revision4 trace 契约（V03-S1.2 已批准，实施中）

2026-09-28 用户批准 V0.3 S1.2 规格并授权实施。正式纳入 [V0.3_REPORT_CONTRACT_PROPOSAL.md](V0.3_REPORT_CONTRACT_PROPOSAL.md) 的 V03-S1.2 §1–§9 及 §11 冻结字段、类型、ID、错误、迁移与验证规则；保留原文件名及此前 PROPOSAL_ONLY 审查记录。该文档是本节的规范性类型表，不是另一个可选 schema。其后修订记录用于追溯，不改变本次批准版本。

schemaVersion=1；仅 trace 输出 schemaRevision=4；analyze/observe 继续 revision3；revision2 baseline loader 保持原要求。ITraceBackend 的 bindingRegistered 是内部通知，公共 JSON 仍使用 trace.bindings: ApiBinding[]。动态与初始 binding 同契约，注册先于引用、各 generation 保留；receivedAt 由 host 首次成功接纳 eventId 时固定。

2026-10-03 用户批准revision4实现前的activeUntil最小契约澄清：ApiBinding.windows[].activeUntil字段仍REQUIRED，类型UTC|null。null必有window.complete=false；complete=true必有真实合法UTC closing fact；UTC+complete=false同样合法，不建立反向约束。cleanup.status与coverage关闭独立，不互相猜测或补造；未知end不得以stop/stopRequested/finalization/session.completedAt/recordingEndedAt/export/write/当前系统时间替代。任一适用窗口未知关闭或不完整不得提升binding/target/session完整状态或生成not_observed_in_window。详细格式/真实性与TR-038/039反例依规范性类型表§5/§9。版本、TraceEvent/registration稳定字段和其他范围不变；这不是revision5或N8 amendment，N8封存成绩及历史证据不改。

本节的批准不等于产品完成。N2 只建立规范化接缝，当前 CLI 尚不提供 trace，版本/能力元数据仍真实保持 0.2.0/apiTrace=false。revision4 serializer/validator、CLI 和对应完整验收按 V03-N9 实施；实际结果见 V0.3_IMPLEMENTATION_STATUS.md。旧 static/runtime 字段、规则与历史样本不因本节而改写。


## V03-CAP-R3 approved capability contract (2026-10-06)

Authority: human supervisor approved the conversation PLAN and five supplements,
plus the Observer-failed/reliable-runtime-prefix branch. This supersedes only the
completion contract, never historical results. Product: **Timezone Evidence Analyzer
Prototype**, best-effort evidence, not determination of actual application timezone
or exhaustive source coverage. V03-S1.2 remains the historical native technical spec.
New outputs use the existing fields schemaVersion=1, schemaRevision=5; no second
version field or legacy-output switch. Ruleset remains 0.1-r2.

### Request, provenance, result and exit contract

S = static.file_identity/static.pe_imports/static.version_metadata/
static.companion_metadata/derived.timezone_hints; R = runtime.process_snapshot/
runtime.module_snapshot; A = derived.static_runtime_correlation; F = trace.frida_native.

| Valid selector | requested | Origin / current work |
|---|---|---|
| analyze local.exe | S | current static collectors and rules |
| observe --pid | R | current Observer |
| observe --exe, with or without --pid | S+R+A | current static, Observer, correlation |
| observe --baseline, with or without --pid | S+R+A | accepted revision2 static facts; current file identity/hash verification, Observer, correlation |
| trace --pid | R+F | current Observer; native never executes |
| trace --exe, with or without --pid | S+R+A+F | current static, Observer, correlation; no native |
| trace --baseline, with or without --pid | S+R+A+F | accepted baseline plus current verification/Observer/correlation; no native |

requested is fixed by valid request semantics and never changed by failure.
Registry is never requested by these modes. exe/baseline are mutually exclusive;
existing duplicate/unknown/missing/range errors remain exit2. json/verbose/output
do not change capability requests. observe keeps cycles1..20/interval0..1000ms,
defaults3/250ms and total wait<=10000ms. trace Observer stays1cycle/0ms;
scope/root|existing-tree, duration1..30000ms/default5000 and max-events1..20000/default20000
are validated/request metadata, never native freeze/wait/recording instructions.

Reliable basis L: accepted complete/legal-partial static foundation with checked
file identity/full hash, usable PE/import results and valid facts/refs; OR at least
one identity/ref-valid process_presence. Capability rows, diagnostics, requestedPath,
default unknown, null/empty templates, rejected baseline or orphan modules do not
establish L. Legitimate completed zero-import inspection is a static foundation.

| Result | analysis.status | Exit absent higher error |
|---|---|---|
| analyze/observe all requested work complete | complete | 0 |
| existing legal nonfatal partial with L | partial | 0 |
| Observer ordinary FAILED with L, including runtime-only prefix | partial | observe7 / trace8 |
| Observer ordinary FAILED without L | failed | observe7 / trace8 |
| native-disabled trace with L | partial | 8 |
| native-disabled trace without L | failed | 8 |

Never relabel actual Observer failure as nonfatal partial to return0. Unrequested
native UNAVAILABLE never lowers analyze/observe. Accepted partial baseline stays
partial. Failure of report integrity permits no trustworthy report.
Priority is classified, not numeric max: argument2; original input/admission3/4
or identity-selection7; internal/producer/validator5; actual output failure6;
then observe ordinary failure7 / trace unavailable-or-observation failure8; otherwise0.
BASELINE_IDENTITY_MISMATCH/TARGET_IDENTITY_MISMATCH/AMBIGUOUS_TARGET keep7 in trace.
Ordinary NOT_OBSERVED/access denial/process exit/snapshot failure become trace8.
Trusted retained facts may produce partial with internal5; report-integrity failure
must not emit a trusted JSON. Output failure does not falsify acquisition facts or
claim delivery. Real truncated stdout may remain with exit6, never a synthetic tail.

### Fixed ten capabilityResults

Each valid report has exactly10 rows in this order, unique IDs, no extra fields.

| id | source | provider | Evidence ownership / allowed outputPaths |
|---|---|---|---|
| static.file_identity | static | builtin | 0; /application/path,/application/sha256,/application/identityStatus |
| static.pe_imports | static | builtin | static method pe_import or pe_header; /staticAnalysis/pe,/staticAnalysis/imports/normal |
| static.version_metadata | static | builtin | static version_resource; /application/fileVersion,/application/productName,/application/companyName,/application/metadataLanguage,/application/metadataProvenance |
| static.companion_metadata | static | builtin | static directory_metadata; /staticAnalysis/directory |
| derived.timezone_hints | derived | builtin | 0; /framework,/timezoneSources,/timezoneSourceEvidence |
| runtime.process_snapshot | runtime | toolhelp_snapshot | runtime process_presence; /runtimeObservation/processes |
| runtime.module_snapshot | runtime | toolhelp_snapshot | runtime module_presence; /runtimeObservation/modules |
| derived.static_runtime_correlation | derived | builtin | 0; /runtimeObservation/comparisons |
| trace.frida_native | trace | frida | trace api_entry_observed, this release0; /trace only for trace request |
| trace.registry | trace | null | this release0; no outputPaths |

Required keys: id/source/provider fixed above; requested:boolean;
availability:AVAILABLE/UNAVAILABLE/NOT_SUPPORTED/NOT_IMPLEMENTED/NOT_ASSESSED;
status:COMPLETE/PARTIAL/FAILED/UNAVAILABLE/NOT_SUPPORTED/NOT_IMPLEMENTED/NOT_REQUESTED;
origin:COLLECTED/BASELINE_REUSED/DERIVED/NONE; reason:null or exact
{code:string,message:string}; evidenceProduced:nonnegative JSON integer;
outputPaths:unique JSON Pointer array; limitations:unique code array.
Only registry provider may be null. No other required field is nullable except reason.
reason code1..64 ASCII [A-Z0-9_], message1..256 valid UTF8 bytes, fixed summary;
raw paths/native errors remain diagnostics. limitations<=8, each1..64 ASCII code.

requested=false => statusNOT_REQUESTED/originNONE/count0/outputPaths[].
requested=true: AVAILABLE with COMPLETE/PARTIAL/FAILED and real COLLECTED/DERIVED/
BASELINE_REUSED origin; UNAVAILABLE with UNAVAILABLE and NONE (or accepted baseline
saved result); NOT_SUPPORTED with same status and NONE/BASELINE_REUSED;
NOT_IMPLEMENTED with same status/NONE. Requested NOT_ASSESSED is invalid.
AVAILABLE describes eligibility, not guaranteed permissions/success.
PARTIAL/FAILED/UNAVAILABLE/NOT_SUPPORTED/NOT_IMPLEMENTED require reason.
COMPLETE can count0 when a real bounded check completed; defaults are not a check.
COLLECTED includes actually attempted failed collection with zero retained evidence.
DERIVED requires actual rules/correlation, never default unknown.

Baseline loader remains unchanged revision2-only. Rejection never marks reuse.
Current identity/hash verification is COLLECTED; other static rows and old hints
are BASELINE_REUSED, no recollection or rescoring. Old stage complete/not_applicable
mapsCOMPLETE, partial mapsPARTIAL, failed mapsFAILED, not_supported mapsNOT_SUPPORTED,
not_run mapsUNAVAILABLE. Baseline object/raw facts/IDs/refs stay unchanged.
evidenceProduced is unique-ID ownership in top-level evidence, NOT new acquisition;
embedded staticBaseline.evidence is not counted again. Derived references count0;
trace counts Evidence IDs, not raw entries or aggregate.count. Do not sum overlapping
capability counts as independent facts. Global evidence total uses unique top-level IDs.
Pointers must be allowed and resolve; empty/null can resolve but establish no success/L.

C16 rejects requested capability UNAVAILABLE->COMPLETE and hidden requested failure
under report complete; permits unrequested native UNAVAILABLE plus report complete;
rejects partial established solely by capability metadata.

### Native-disabled output, safety and quality

Native is OPTIONAL, availabilityUNAVAILABLE; re-enable/repair/research DEFERRED.
No CLI/env/config switch. Short circuit before worker location/hash, private native
directory, freeze/session, GroupHost construction/worker/attach. Current basic
Observer is explicitly allowed. reason=NATIVE_TRACE_DISABLED_FOR_RELEASE.
trace.status=unavailable; native session/backend/epochs/frozenAt/rootProcessId=null;
targets/excluded/bindings/events/aggregates/traceFindings=[]; loss=null;
cleanup.status=not_run, empty processes/diagnostics. Request scope/limits remain metadata.
Required limitations NATIVE_TRACE_UNAVAILABLE/NO_NATIVE_RECORDING/TIMEZONE_USAGE_NOT_VERIFIED.
No native Evidence/ready/zero-call/window/cleanup-success conclusion. Historical
INTERNAL_IO_CANCELLATION is a known issue, not this unexecuted request's runtime error.
Registry availabilityNOT_IMPLEMENTED/requestedfalse/statusNOT_REQUESTED.

MUST: existing basic static-runtime correlation, valid sources/refs, exact_path vs
name_only, partial unmatched=>unknown, matched=>observed_module, complete unmatched
=>bounded not_observed; module presence is not API use, no static-score rewrite.
SHOULD: extra framework/module combinations/recognition coverage. Coverage gaps
do not become release blockers. Identity/corruption/false evidence/complete/source
mixing/resource bypass or optional failure breaking other modes remain Tier1.

### Resource applicability and build/test boundaries

Existing static1GiB/hash1MiB/PE96/importDLL1024/symbol32768/string4096/total8MiB/
version2MiB/probe128 remain collector limits. baseline32MiB/depth64 are INPUT limits,
not output caps. Observer8192 global/128 selected/cycle/1024 modules/process/32768
session and bounded cycles/waits remain. Unchanged collectors reuse scoped proofs.
Common capability fields have fixed10/bounded strings/allowed pointers/counts;
measure actual serialization/residency, do not copy facts/baseline for accounting.
Do not introduce a unified output48MiB cap for analyze/observe.
Trace additions alone retain50331648 bytes, normalCeiling50298880, terminalReserve32768.
Existing canonical projection is the charging basis, not full report JSON; add the
entire capabilityResults block and disabled projection to this trace-only accounting.
Common fields are not a free extra reserve. Test legal encoding and exact/+1 at the
applicable counter seam, not by inventing native events or restarting capacity campaign.
Native raw16MiB/event20000/event16KiB/frame1MiB/normalized32MiB, binding64/map4096/
targets16/queue256+512KiB/two inflight/FIFO ACK, prepare10s/attach2s/cleanup cooperative3s,
recording30s and native timing/handles/worker-agent peaks are unreachable this release;
retain historical numbers/results, no native rerun or false budget PASS.

Future release BUILD_TESTING=OFF, fixed native-disabled, no worker manifests;
reject such manifest configuration rather than restore/search assets. Explicit
package allowlist excludes worker/helper/agent/diagnostics. Preserve all historical
source/assets/evidence. Tests use exact target/case allowlist in independent roots;
no default CTest/wide TRACE/whole scripts/native preflight/build/download/attach.
C14 uses nonexecuted adjacent assets/canary. No full native implementation refactor.
