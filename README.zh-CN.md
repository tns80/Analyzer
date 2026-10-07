# Analyzer

[English](README.md) | 简体中文

面向 Windows x64 可执行程序的分析工具，结合静态分析、运行时进程观察，以及针对时区相关 Win32 API 的受控行为证据采集。

**版本：** [v0.4.0](https://github.com/tns80/Analyzer/releases/tag/v0.4.0) · **平台：** Windows x64 · **运行时后端：** Microsoft Detours 4.0.1

Analyzer 帮助你区分可执行文件的元数据、实际观察到的进程与模块存在事实，以及在指定观察窗口内采集到的 API 入口事件。

## Analyzer 能做什么

- **静态分析：** 检查 PE 头、普通导入表、版本资源和配套文件元数据。
- **运行时观察：** 通过只读方式采集进程与模块快照，并与静态证据关联。
- **受控行为观察：** 在观察下启动一个原生 x64 可执行程序，采集固定四个时区／本地时间 API 的入口事件。
- **证据与验证：** 生成带证据引用的 Revision 6 JSON 报告，并进行离线验证。

静态线索和进程／模块快照不能证明某个 API 已被调用。行为采集仅覆盖下方固定配置，不支持任意选择 API。

| 能力 | V0.4 |
|---|---|
| 可执行文件静态分析 | 支持 |
| 运行时进程／模块观察 | 支持 |
| 静态与运行时关联 | 支持 |
| 受控根进程启动 | 支持 |
| 时区 API 行为观察 | 支持 |
| 带证据引用的报告 | 支持 |
| 离线验证器 | 支持 |
| 对现有 PID 进行行为附加 | 不支持 |
| 子进程传播 | 不支持 |
| 注册表行为追踪 | 不支持 |
| x86／ARM64 运行时插桩 | 不支持 |

## 快速开始

1. 从 [v0.4.0 Release](https://github.com/tns80/Analyzer/releases/tag/v0.4.0) 下载 **[Analyzer-0.4.0-win-x64.zip](https://github.com/tns80/Analyzer/releases/download/v0.4.0/Analyzer-0.4.0-win-x64.zip)**。
2. 解压到 **ASCII 目录**，例如 `C:\Tools\Analyzer`。将 `analyzer.exe` 与 `analyzer-m1-instrumentation.dll` 放在同一目录中。
3. 使用 Windows x64，并安装 **x64 Visual C++ Runtime / UCRT**。ZIP 不会安装系统依赖。选择当前用户有权运行的普通、非保护、原生 x64 可执行程序。目标 EXE 路径支持 Unicode。

在解压目录中打开命令提示符，执行：

```bat
analyzer.exe --help
analyzer.exe analyze C:\Windows\System32\ping.exe --json
analyzer.exe run --exe C:\Windows\System32\ping.exe --end-target --duration-ms 3000 --json --output new-report.json -- -n 3 127.0.0.1
trace_report_validate.exe new-report.json
```

在 PowerShell 中，请在可执行文件名前加上 `.\`。`new-report.json` 必须是尚不存在的新文件。

`analyze` 只检查文件，不启动目标。`run` 启动所选程序并请求行为观察。验证器离线检查保存的报告。

### run 的行为

| 设置 | 行为 |
|---|---|
| 目标 | 原生 x64 EXE 的绝对路径；必须显式传入 `--end-target` |
| 工作目录 | 目标 EXE 所在目录 |
| 环境与启动 | 原样继承环境；不经过 shell |
| 输入输出 | 目标 stdin／stdout／stderr 通过 NUL 隔离；使用 `--json` 时，Analyzer 将 JSON 写到 stdout，诊断写到 stderr |
| 输出文件 | 必须为新文件；不会覆盖已有文件 |
| 观察时长 | `--duration-ms`：默认 1000 ms；允许 100–10000 ms |
| 保留事件上限 | `--max-events`：允许 1–1024 |

所选根进程自然退出，或由 Analyzer 通过保留的进程身份与句柄结束。V0.4 不提供“脱离观察后继续运行”的模式。

## 行为 API 配置

固定配置为 `v04-win32-tz-1`。事件记录 **函数入口**，并采用以下上下文分类：

| Win32 API | 记录的上下文 |
|---|---|
| `GetLocalTime` | 系统默认上下文：`system_default_requested` |
| `GetTimeZoneInformation` | 系统默认上下文：`system_default_requested` |
| `GetDynamicTimeZoneInformation` | 系统默认上下文：`system_default_requested` |
| `SystemTimeToTzSpecificLocalTime` | 时区参数为 `NULL` → `system_default_requested`；非 NULL → `explicit_argument` |

对于转换 API，仅分类时区参数是否为空。插桩不会读取指针内容或 `TIME_ZONE_INFORMATION` 内容，也不记录指针地址、返回值、调用栈或调用方模块。

入口事件 **不能证明** API 成功、返回的时间／时区值、应用实际采用某个时区，或时间转换结果。

## 工作原理

```mermaid
flowchart LR
    A["目标 EXE"] --> B["Analyzer 控制器"]
    B --> C["受控挂起启动"]
    C --> D["Detours 插桩 DLL"]
    D --> E["有界共享内存事件传输"]
    E --> F["证据 / Revision 6 JSON 报告"]
    F --> G["离线验证器"]
```

控制器先验证根进程身份与 DLL 就绪状态，再开启记录。随后关闭记录、排空事件，并报告根进程退出和资源清理是否已确认。这是有界观察生命周期，不是通用沙箱或调试器。

## 如何理解结果

| 结果 | 能说明什么 |
|---|---|
| 已验证的正事件／`observed` | 在该会话的观察窗口内，观察到了已批准 API 的入口 |
| 完整且无损的零事件窗口／`not_observed_in_window` | 在该窗口内，没有观察到该 API 的已批准入口 |
| 不完整、有丢失或失败的零事件观察／`unknown` | 覆盖不足，无法形成否定结论 |

**零事件不能证明应用永远不使用某个 API。** 记录门开启（`OPEN`）之前的启动阶段不在覆盖范围内。部分完成的会话仍可保留已验证的正向事实。

请结合各能力的状态及其证据引用，查看窗口、丢失和清理字段。行为观察不可用时，静态与运行时事实仍可能有用。

## 支持范围

V0.4 支持 **Windows x64**、**当前用户**，以及 **在观察下启动的单个普通、非保护根进程**。行为采集采用固定四 API 配置，提供 Revision 6 报告与离线验证。

## 当前限制

以下能力在 V0.4 中不支持或延期：

- **平台：** x86 运行时插桩、ARM64。
- **采集方式：** 对现有 PID 进行行为附加、子进程传播、运行时任意 API 选择、Frida 回退。
- **证据：** 注册表行为追踪、CRT 观察、调用栈／调用方模块采集、内核插桩。
- **受保护目标与兼容性：** 提权／保护绕过、PPL、反作弊、DRM、商业兼容性认证。

对现有进程进行进程／模块观察，与行为附加是不同能力。上述限制不构成未来支持承诺。

## 报告与验证

V0.4 的公开报告（包括行为报告）采用 **`schemaVersion = 1`** 与 **`schemaRevision = 6`**。证据引用将观察结果连接到对应事实。

Baseline 输入仍 **仅支持 revision2**；新的 Revision 6 报告不能作为 baseline 输入。离线验证器支持 Revision 6，保留历史 revision4／5 验证语义，并拒绝未知报告 revision。

参阅 [Revision 6 JSON schema](schema/report-revision6.schema.json) 与 [报告合同](V0.4_REVISION6_CONTRACT.md)。合同文件是历史基础阶段记录，其中的阶段状态说明不代表当前 Release 状态。

## 发布版本

最新发布：**[Analyzer V0.4.0](https://github.com/tns80/Analyzer/releases/tag/v0.4.0)**。

安装包：**Analyzer-0.4.0-win-x64.zip**。普通用户推荐从正式 Release ZIP 开始使用。

SHA256：

```text
f537a54476e1cc8fd03ae305dbfdedd4df1009cf75d105bcb00d7f6605ded55d
```

## 开发说明

普通用户推荐使用 v0.4.0 正式发布的二进制文件。源码构建与测试文档正在整理。

发布后的可复现性审计发现，已发布版本的测试源码完整性缺陷影响文档中的开发者 [BuildAndTest 流程](tools/BuildAndTest.ps1)。这一限制不改变冻结的 Release 二进制认证结论。本项目不声称 fresh clone 后构建与测试全流程已通过。

## 技术记录

V0.4 已按冻结的 Detours 计划完成。以下记录说明该版本的有限范围：

- [正式安装包使用说明](dist/v0.4-detours-final-20261007-01/Analyzer-0.4.0-win-x64/README_V0.4.md)
- [冻结的 V0.4 Detours 计划](V0.4_DETOURS_PLAN.md)
- [V0.4 完成记录](V0.4_COMPLETION_RECORD.json)
- [冻结的验收映射](V0.4_ACCEPTANCE_MAPPING.json)
