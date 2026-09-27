# Windows Per-App Environment Analyzer — 项目入口

> 文档修订：2026-09-26 / R2  
> 当前交付：用户已批准 R2 并授权实施 V0.1；源码与本机 Windows 构建已交付。按本次批准的 R2+A1 验收 85/85 ID PASS；缺少现成映射盘的子场景 NOT_APPLICABLE。
> R2 表示文档第二次修订，不是 Analyzer V0.2；程序实施范围仍最多到获授权的 V0.1。

## 1. 当前任务与权限

| 项目 | 状态 |
|---|---|
| 当前任务模式 | `IMPLEMENT_V0_1`；已提交报告并停止 |
| 当前程序开发授权 | 用户明确授权 V0.1；不包含后续阶段 |
| 当前待补事项 | V0.1 已构建并交付；提交报告后停止 |
| V0.2 / V0.3 / V1.0 | 路线图背景，不是当前实施指令 |
| 文档状态 | R2 已获用户批准；批准时的 hash 见 artifacts/m0 |
| 软件实现与测试状态 | 已实现；R2+A1 下85必测ID通过；`READY FOR V0.2 REVIEW`，仅供审查 |

**“文档描述了 V0.1”与“用户授权现在开发 V0.1”是两件事。**  
用户要求优化方案时，只交付文档；不得根据规格中的“必须实现”自行切换为开发任务。

当前结果见 [Completion Report](COMPLETION_REPORT.md)、[逐项验收矩阵](artifacts/release-v0.1-a1/ACCEPTANCE_MATRIX.md)、[使用与复现](USER_GUIDE.md)。M0 记录见 [M0_REPORT](artifacts/m0/M0_REPORT.md)。批准时的 README 保存在 [R2 快照](artifacts/m0/README.R2.approved.md)；其他 R2 规范中的 DOCUMENT_REVIEW/NOT_RUN 是批准前文档交付历史，不代表本次实施结果。产品功能、契约和评分未改；映射盘验收环境按用户批准调整，见 [R2+A1](V0.1_CHANGE_A1.md)。[V0.1压缩包](dist/Analyzer-0.1.0-win-x64.zip) 已生成。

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
| JSON 类型、枚举、空值、证据 ID、兼容性 | REPORT_CONTRACT |
| V0.1 行为、识别规则、资源预算、CLI | V0.1_IMPLEMENTATION_SPEC |
| 测试 ID、预期、通过门槛 | V0.1_ACCEPTANCE_TESTS |
| 工作包顺序、执行产物与停点 | EXECUTION_PLAN |

发现冲突时记录具体段落与影响，不自行选取更宽松的解释。验收文件不能暗中增加未批准功能；规格文件不能通过改预期使失败测试“变绿”。

## 5. 已收敛的 V0.1 决策

V0.1 使用 C++20、MSVC、CMake、Windows SDK，发布形态为 Windows 11 x64 CLI；分析 x86/x64 文件不要求另做 x86 Analyzer。

只解析普通导入；延迟导入明确标记为不支持。不集成 DiE，不扫描依赖图，不解析 ASAR/JAR，不加入外部规则脚本或插件系统。

报告区分能力支持、步骤完成度与结论强度；`recommendedAdapters` 始终为空；未知不能写成不存在。具体规范以对应主文件为准。

## 6. 后续实施与停止

本次用户已明确批准并授权 V0.1。执行顺序如下；当前已完成V0.1并提交报告；未获V0.2授权，不进入后续阶段：

```text
确认已批准基线与仓库现状
  → 按 EXECUTION_PLAN 完成 V0.1 工作包及其测试
  → Windows 完整验收
  → 提交完成报告与证据
  → STOP
  → 等待用户明确批准下一阶段
```

工作包是 V0.1 内部开发顺序，不是额外产品版本。没有阻塞时可在已授权的 V0.1 内连续推进；通过测试永远不等于获得 V0.2 授权。

用于后续单独授权的示例文字：

> 我批准采用 R2 文档作为本次 V0.1 基线。请先核对仓库是否已有实现及已发布报告，再只实施 V0.1。完成验收和报告后停止，不开始 V0.2。

这段示例自身不构成授权。
