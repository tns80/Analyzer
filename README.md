> **当前实施授权（2026-09-28）：V0.3 S1.2 implementation authorization granted。** 用户已明确批准 S1.2 并授权实施、构建、测试和当前分支 checkpoint/push。当前进度、证据与恢复入口见 [V0.3_IMPLEMENTATION_STATUS.md](V0.3_IMPLEMENTATION_STATUS.md)。下文 review-only、PROPOSAL_ONLY、IMPLEMENTATION_NOT_AUTHORIZED 与 STOP 描述此前真实阶段，不撤销本次授权。N3A、PB、threshold freeze 专门门禁仍有效；技术规格版本保持 V03-S1.2，不自动进入 V1。

> **当前授权更新：V0.3 REVIEW / SPECIFICATION ONLY（2026-09-27）。** V0.2 已完成；本次用户只批准基线审计、范围锁定、规格/契约提案/验收/计划，未批准主体编码。以下原有“未授权V0.3/STOP”状态描述上次V0.2固化；当前仅由本段覆盖审查权限，旧安全边界继续约束 analyze/observe。
>
> 按下文原阅读顺序与V0.2资料恢复事实，再读 [V0.3_BASELINE_AUDIT](V0.3_BASELINE_AUDIT.md) → [V0.3_IMPLEMENTATION_SPEC](V0.3_IMPLEMENTATION_SPEC.md) → [REPORT_CONTRACT提案](V0.3_REPORT_CONTRACT_PROPOSAL.md) → [V0.3_ACCEPTANCE_TESTS](V0.3_ACCEPTANCE_TESTS.md) → [V0.3_EXECUTION_PLAN](V0.3_EXECUTION_PLAN.md)。V0.2_USER_GUIDE.md 与 release2/manual-validation 也须核对。
>
> V0.3 的定义是 Deep Timezone Trace Prototype；架构/范围均为待用户审查的提案。正式 REPORT_CONTRACT 未修改，实际产品仍0.2.0/schema1 revision3。五份文档完成后STOP，只有用户明确“批准 V0.3 规格，开始实施”才允许V03-N2/N3。Frida默认权限策略冲突详见基线审计和规格§3，禁止直接安装默认后端开始hook。

# Windows Per-App Environment Analyzer — 项目入口

当前阶段：**V0.2 Runtime Observer 已完成，STOP**。2026-09-27 已完成文档状态固化；跨会话交接入口为 [Completion Report 第 12–16 节](V0.2_COMPLETION_REPORT.md#12-跨会话恢复现场)。用户已明确授权 V0.2，未授权 V0.3。产品 0.2.0 / schemaVersion 1 revision 3 / ruleset 0.1-r2。

[本阶段 Completion Report](V0.2_COMPLETION_REPORT.md)、[33 项 V0.2 验收矩阵](artifacts/v0.2/release2/ACCEPTANCE_MATRIX.md)、[V0.1 回归矩阵](artifacts/v0.2/release2/v0.1-regression-matrix.csv)、[使用说明](V0.2_USER_GUIDE.md)、[Windows x64 包](dist/Analyzer-0.2.0-win-x64.zip)。

## 1. 当前任务与权限

静态分析保留，新增非侵入式 Tool Help 进程/模块快照。源码、测试、实际 JSON 与证据已交付；不启动目标，不注入、不追踪 API、不修改目标环境。READY FOR V0.3 REVIEW 只供审查，**不得自动实施 V0.3**。

当前 Git master 无 commit，工作区成果未自动提交或推送；产品源码版本以 source-manifest 和产物 SHA256 标识；release2 中的文档 hash 是交付时快照，本次文档固化的差异与范围见 Completion Report 第 16 节，不回写历史清单。最终证据目录为 artifacts/v0.2/release2，旧失败与中间日志保持原样。

V0.1 历史结果：[Completion Report](COMPLETION_REPORT.md)、[R2+A1](V0.1_CHANGE_A1.md)、[85 项矩阵](artifacts/release-v0.1-a1/ACCEPTANCE_MATRIX.md)。现成映射盘子场景继续为用户批准的 NOT_APPLICABLE。R2 是原文档修订，不是 V0.2；旧规范中的 DOCUMENT_REVIEW/NOT_RUN/V0.1-only 属相应历史阶段，不能覆盖当前明确授权和实际验收。
## 2. 项目定位

Analyzer 的长期目标是为用户指定的 Windows 应用收集证据，判断它在**实际观察到的场景中**如何获得时区与本地时间，为独立的 Environment Adapter 提供依据。

V0.1 只建立静态基线：文件身份、PE 信息、普通导入表、有限配套文件线索、可追溯的候选判断。它不证明实际调用、不修改任何时区、不执行适配器。

## 3. 必须遵守的阅读顺序

先读本文件，然后按以下顺序完整阅读：

1. [AGENTS.md](AGENTS.md)：任务模式、安全边界、阶段授权与停止规则。
2. [MASTER_ROADMAP.md](MASTER_ROADMAP.md)：项目全貌、能力边界与升级门槛。
3. [REPORT_CONTRACT.md](REPORT_CONTRACT.md)：统一字段、状态、证据与兼容规则。
4. [V0.1_IMPLEMENTATION_SPEC.md](V0.1_IMPLEMENTATION_SPEC.md)：V0.1 唯一功能范围、规则表与错误策略。
5. [V0.1_ACCEPTANCE_TESTS.md](V0.1_ACCEPTANCE_TESTS.md)：验收输入、精确预期和退出条件。
6. [EXECUTION_PLAN.md](EXECUTION_PLAN.md)：获授权后的执行顺序、工作包与交付检查。

理解以上文件后，再阅读：

- [REVIEW_AND_CHANGES.md](REVIEW_AND_CHANGES.md)：原文问题、明确变更、取舍和本次审查结果。
- [TECHNICAL_REFERENCES.md](TECHNICAL_REFERENCES.md)：官方技术依据；不是额外功能清单。
- `SOURCE_MANIFEST.json`：本次审查所依据的五份原文件及其 SHA-256。

本次审查原文时，已遵循原 README 的顺序：README → AGENTS → MASTER_ROADMAP → V0.1_IMPLEMENTATION_SPEC → V0.1_ACCEPTANCE_TESTS。新增文件不改变五份原文各自的职责。

## 4. 文档职责与冲突处理

| 事项 | 唯一主要定义位置 |
|---|---|
| 本次任务模式与交付状态 | README |
| 安全禁区、授权、禁止越级 | AGENTS |
| 未来能力与进入条件 | MASTER_ROADMAP |
| JSON 类型、枚举、空值、证据 ID、兼容性 | REPORT_CONTRACT；revision3 Runtime 细节委托 V0.2_IMPLEMENTATION_SPEC |
| V0.1 行为、识别规则、资源预算、CLI | V0.1_IMPLEMENTATION_SPEC |
| 测试 ID、预期、通过门槛 | V0.1_ACCEPTANCE_TESTS |
| V0.2 Observer 行为、Runtime 结构 | V0.2_IMPLEMENTATION_SPEC |
| V0.2 必测 ID 与门槛 | V0.2_ACCEPTANCE_TESTS |
| 已执行成绩、已知限制、恢复入口 | V0.2_COMPLETION_REPORT 及链接的实际证据 |
| 工作包顺序、执行产物与停点 | EXECUTION_PLAN |

发现冲突时记录具体段落与影响，不自行选取更宽松的解释。验收文件不能暗中增加未批准功能；规格文件不能通过改预期使失败测试“变绿”。

## 5. 已收敛的 V0.1 决策

V0.1 使用 C++20、MSVC、CMake、Windows SDK，发布形态为 Windows 11 x64 CLI；分析 x86/x64 文件不要求另做 x86 Analyzer。

只解析普通导入；延迟导入明确标记为不支持。不集成 DiE，不扫描依赖图，不解析 ASAR/JAR，不加入外部规则脚本或插件系统。

报告区分能力支持、步骤完成度与结论强度；`recommendedAdapters` 始终为空；未知不能写成不存在。具体规范以对应主文件为准。

## 6. 当前阶段阅读与停止

先按第 3 节完成原九份文档的阅读，然后依序读取：

1. [V0.2 基线审计](V0.2_BASELINE_AUDIT.md)。
2. [V0.2 实现规格](V0.2_IMPLEMENTATION_SPEC.md)。
3. [V0.2 验收标准](V0.2_ACCEPTANCE_TESTS.md)。
4. [V0.2 完成报告](V0.2_COMPLETION_REPORT.md)及其中实际证据。
5. samples/v0.1-baseline/ 的原 JSON（回归样本，不是新规格）。

V0.2 顺序为 N0..N10；已完成后 STOP。后续修复必须基于当前源码、测试和工作区，不重建实现、不覆盖未提交修改。任何 V0.3、Frida、Detours、API Hook、Registry Trace、Adapter、启动器或环境修改均需独立授权。
