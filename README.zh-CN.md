# Analyzer

[English](README.md) | 简体中文

面向 Windows x64 / x86（WoW64）可执行程序的时区行为证据分析与 Adapter 推荐工具，集成静态 PE 解析（普通导入 + 延迟加载导入）、只读运行时进程/模块观察、受控 Detours 行为插桩、白名单时区注册表追踪与离线报告校验。

**版本：** `v1.1.1`（Schema v1 Revision 11 · Ruleset `1.1-r2`） · **平台：** Windows x64 宿主（支持 x64 与 WoW64 x86 目标） · **运行时后端：** Microsoft Detours 4.0.1

## Analyzer 1.1.1 核心能力

- **静态分析（`analyze`）：** 解析 PE 头、普通导入表与延迟加载导入表（支持 RVA/VA 与 Windows 系统内置 `icu.dll` 识别）、CLR 头、版本资源与配套文件元数据。
- **运行时观察（`observe`）：** 只读 Toolhelp 进程树与模块快照、静态/运行时关联，原生支持复用 `rev2 / rev7 / rev8 / rev9 / rev10 / rev11` 静态基线报告。
- **受控行为观察（`run`）：** 在 Job Object（`KILL_ON_JOB_CLOSE`）托管下启动 x64 或 WoW64 x86 目标程序，提供：
  - 12-API Win32 时区配置（`v11-win32-tz-6`，新增 Win8+ `EnumDynamicTimeZoneInformation` 与 `GetDynamicTimeZoneInformationEffectiveYears`，并通过 `attachedCoreApis` 诚实记录实际挂钩覆盖，未挂钩 API 仅报 `unknown` 而非 `not_observed_in_window`）及 9 项可选 `--extended-runtime-apis`（`RtlQueryTimeZoneInformation` 与 8 个 UCRT 时区函数：`_tzset`、`_localtime64_s`、`_localtime64`、`_localtime32_s`、`_mktime64`、`_get_timezone`、`_get_daylight`、`_get_dstbias`），并支持仅布尔级的 `tzEnvPresent` 感知（绝不读取或落盘 `TZ` 变量值）。
  - `--capture-from-startup`（`DllMain` READY 原子开门，覆盖启动期）与 `--interactive`（支持 `Ctrl+C` / `CTRL_BREAK` 正常收尾）。
  - 动态加载感知（`LdrRegisterDllNotification`）：记录运行期短命/卸载 DLL 基址历史（`moduleLoads` / `t:<sha256>`）并与 Toolhelp 快照（`r:<sha256>`）融合反查 `callerModule`（零原始指针泄露）；对 `/MT` 宿主晚加载的 `ucrtbase.dll` / `msvcrt.dll` / `advapi32.dll` 即时补挂扩展探针。
  - `--trace-registry`（严格白名单 HKLM 时区注册表子树，非白名单键零记录、绝不读取注册表键值内容）：引入零堆分配 `ntdll!NtQueryKey` 规范路径回溯（解决分段逐级打开与 `ControlSetNNN` 展开）、512 槽 LRU 句柄血缘表，以及 Native 层 `NtOpenKey` / `NtOpenKeyEx` / `NtQueryValueKey` 挂钩。
  - `--propagate-children`（有界同位数子进程传播，扩容至最多 64 进程，基于 Job Object 存活进程等待兼容秒退启动器，对 CIG `MicrosoftSignedOnly` / `StoreSignedOnly` 子进程安全 fail-open 并细分上报 `skipReasons`）；另提供 opt-in 参数 `--propagate-cross-arch`（通过已封印的 WoW64 x86 侧车中继追踪 `x64 -> x86` 跨位数子进程）。
- **证据驱动推荐与多格式导出：** 基于已核验证据确定性生成 `processModel` 与 `recommendedAdapters`（`1.1-r2`，严格隔离纯 CRT 事件与 `win32_tz_api_hook`，涵盖 Windows 系统 `icu.dll` -> `icu_tz_override` 与 `tzEnvPresent` 提示），支持 `--format json|summary|markdown|html`（HTML 为 100% 离线自包含文档）。
- **双报告对比（`diff`）与离线校验（`trace_report_validate`）：** 对比两份报告的静态、行为与推荐增量（独立输出 `hasStaticChanges` / `hasBehavioralChanges` / `hasRecommendationChanges`，支持跨版本 `rev9 -> rev11`）；离线校验器完整兼容 Revision 4–11。

| 能力 | V0.4 | V1.0 | V1.1 |
|---|---|---|---|
| PE 头与普通导入表静态分析 | 支持 | 支持 | 支持 |
| PE 延迟加载导入表与系统 `icu.dll` 识别 | 不支持 | 延迟加载 | 延迟加载 + 系统 `icu.dll` |
| 运行时进程/模块快照与基线复用 | 支持 | 支持 | 支持（rev2/7/8/9/10/11） |
| Win32 时区 API 与可选 CRT/NT 探针 | 4 APIs | 10 核心 + 3 可选 | 12 核心（`attachedCoreApis`）+ 9 可选 + `tzEnvPresent` |
| 启动期捕获（`--capture-from-startup`） | 不支持 | 支持 | 支持 |
| 调用方模块归属（`callerModule`） | 不支持 | Toolhelp（`r:`） | Toolhelp（`r:`）+ LDR 短命 DLL（`t:`） |
| `/MT` 宿主晚加载 CRT 动态补挂 | 不支持 | 不支持 | 支持（`LdrRegisterDllNotification`） |
| 交互式窗口（`--interactive`）与 Job Object 等待 | 不支持 | 根进程退出 | 存活进程 Job 等待 |
| 白名单时区注册表追踪（`--trace-registry`） | 不支持 | Win32 `Reg*`（64 槽） | Win32 + `NtQueryKey` + Native `Nt*`（512 LRU） |
| 受控子进程传播（`--propagate-children`） | 不支持 | 16 同位数 | 64 进程 + CIG fail-open + 可选 `--propagate-cross-arch` |
| WoW64 x86 行为插桩 | 不支持 | 支持 | 支持 |
| 证据驱动 `processModel` 与 `recommendedAdapters` | 不支持 | `1.0-r1` | `1.1-r2` |
| Markdown / 离线 HTML 导出与 `analyzer diff` | 不支持 | 支持 | 支持（含 `skipReasons`、`tzEnvPresent`、`moduleLoads`） |
| 离线校验器向后兼容 | rev4–6 | rev4–9 | rev4–11 |
| 现有 PID 附加 / CIG 绕过 / 内核驱动（`KUSER_SHARED_DATA`） | 不支持 | 不支持 | 不支持 |

## 快速开始

```powershell
# 静态分析（JSON / Markdown / 离线 HTML）
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --json --output report-static.json
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --format html --output report-static.html

# 受控行为观察（启动期 + 白名单注册表 + 子进程传播 + 扩展 CRT 探针）
# 若需追踪 x64 -> WoW64 x86 跨位数子进程，可追加 --propagate-cross-arch
.\analyzer.exe run --exe C:\path\to\app.exe --end-target --capture-from-startup --trace-registry --propagate-children --extended-runtime-apis --duration-ms 5000 --json --output report-run.json

# 对比两份报告（支持跨版本如 rev9 -> rev11）
.\analyzer.exe diff report-before.json report-after.json --format markdown

# 离线契约校验（兼容 rev4–rev11）
.\trace_report_validate.exe report-run.json
```

## Fresh-Clone 一键构建与验证

环境要求：Windows x64、Visual Studio 2022（含 x64 与 x86 MSVC 工具链）、CMake >= 3.24、Python 3。内置 Detours 4.0.1 直接由 `third_party/detours/src/` 源码编译，无需外部预编译库。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\DevBuildAndTest.ps1
```

脚本自动校验第三方依赖 SHA-256、编译 x64/x86 夹具、WoW64 x86 封印侧车与 x64 Analyzer、运行全部 15 项 CTest 单元测试（含 `V11-CONTRACT`），并执行 V1.0 兼容与 V1.1 端到端实机验收矩阵。

## 边界与非目标

- 仅支持当前普通用户权限下可运行的常规非保护 x64 与 WoW64 x86 可执行程序。
- 不执行提权、PPL/反作弊/DRM 绕过、CIG 签名缓解策略篡改（受 CIG 保护子进程安全 fail-open 并记录 `skipReasons.cig`）、已有 PID 注入、内核挂钩与 `KUSER_SHARED_DATA` 拦截（在报告中显式声明 `KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE`），且绝不修改系统或目标的时区、注册表与环境变量。
- 窗口内零事件仅证明 `not_observed_in_window`，不证明应用不存在未触发的时区读取路径。
