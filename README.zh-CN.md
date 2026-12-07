# Analyzer

[English](README.md) | 简体中文

面向 Windows x64 / x86（WoW64）可执行程序的时区行为证据分析与 Adapter 推荐工具，集成静态 PE 解析（普通导入 + 延迟加载导入）、只读运行时进程/模块观察、受控 Detours 行为插桩、白名单时区注册表追踪与离线报告校验。

**版本：** `v1.0.0`（Schema v1 Revision 9） · **平台：** Windows x64 宿主（支持 x64 与 WoW64 x86 目标） · **运行时后端：** Microsoft Detours 4.0.1

## Analyzer 1.0.0 核心能力

- **静态分析（`analyze`）：** 解析 PE 头、普通导入表与延迟加载导入表（支持 RVA/VA）、CLR 头、版本资源与配套文件元数据。
- **运行时观察（`observe`）：** 只读 Toolhelp 进程树与模块快照、静态/运行时关联，原生支持复用 `rev2 / rev7 / rev8 / rev9` 静态基线报告。
- **受控行为观察（`run`）：** 在 Job Object（`KILL_ON_JOB_CLOSE`）托管下启动 x64 或 WoW64 x86 目标程序，提供：
  - 10-API Win32 时区配置（`v10-win32-tz-4`）及可选 `--extended-runtime-apis`（`RtlQueryTimeZoneInformation`、`_tzset`、`_localtime64_s`）。
  - `--capture-from-startup`（`DllMain` READY 原子开门，覆盖启动期）与 `--interactive`（支持 `Ctrl+C` / `CTRL_BREAK` 正常收尾）。
  - 零目标开销调用方模块归属（`callerModule` 离线反查并关联 `r:<sha256>` 模块证据，不泄露原始内存指针）。
  - `--trace-registry`（严格白名单 HKLM 时区注册表子树，非白名单键零记录、绝不读取注册表键值内容）。
  - `--propagate-children`（有界同位数子进程传播，最多 16 进程，统一由 Job Object 清理）。
- **证据驱动推荐与多格式导出：** 基于已核验证据确定性生成 `processModel` 与 `recommendedAdapters`，支持 `--format json|summary|markdown|html`（HTML 为 100% 离线自包含文档）。
- **双报告对比（`diff`）与离线校验（`trace_report_validate`）：** 对比两份报告的静态导入、行为 API、调用方模块、注册表键与推荐策略增量；离线校验器完整兼容 Revision 4–9。

| 能力 | V0.4 | V1.0 |
|---|---|---|
| PE 头与普通导入表静态分析 | 支持 | 支持 |
| PE 延迟加载导入表解析 | 不支持 | 支持 |
| 运行时进程/模块快照与关联 | 支持 | 支持 |
| Win32 时区 API 行为插桩 | 4 APIs | 10 核心 + 3 可选 CRT/NT |
| 启动期捕获（`--capture-from-startup`） | 不支持 | 支持 |
| 调用方模块归属（`callerModule`） | 不支持 | 支持 |
| 交互式窗口（`--interactive`）与 Job Object 清理 | 不支持 | 支持 |
| 白名单时区注册表追踪（`--trace-registry`） | 不支持 | 支持 |
| 受控子进程传播（`--propagate-children`） | 不支持 | 支持 |
| WoW64 x86 行为插桩 | 不支持 | 支持 |
| 证据驱动 `processModel` 与 `recommendedAdapters` | 不支持 | 支持 |
| Markdown / 离线 HTML 导出与 `analyzer diff` | 不支持 | 支持 |
| 离线校验器向后兼容 | rev4–6 | rev4–9 |
| 现有 PID 行为附加 / ARM64 / 提权绕过 | 不支持 | 不支持 |

## 快速开始

```powershell
# 静态分析（JSON / Markdown / 离线 HTML）
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --json --output report-static.json
.\analyzer.exe analyze C:\Windows\System32\w32tm.exe --format html --output report-static.html

# 受控行为观察（启动期 + 白名单注册表 + 子进程传播 + 扩展 CRT 探针）
.\analyzer.exe run --exe C:\path\to\app.exe --end-target --capture-from-startup --trace-registry --propagate-children --extended-runtime-apis --duration-ms 5000 --json --output report-run.json

# 对比两份报告
.\analyzer.exe diff report-before.json report-after.json --format markdown

# 离线契约校验（兼容 rev4–rev9）
.\trace_report_validate.exe report-run.json
```

## Fresh-Clone 一键构建与验证

环境要求：Windows x64、Visual Studio 2022（含 x64 与 x86 MSVC 工具链）、CMake >= 3.24、Python 3。内置 Detours 4.0.1 直接由 `third_party/detours/src/` 源码编译，无需外部预编译库。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\DevBuildAndTest.ps1
```

脚本自动校验第三方依赖 SHA-256、编译 x64/x86 夹具、WoW64 x86 封印侧车与 x64 Analyzer、运行全部 14 项 CTest 单元测试，并执行 V1.0 端到端实机验收矩阵。

## 边界与非目标

- 仅支持当前普通用户权限下可运行的常规非保护 x64 与 WoW64 x86 可执行程序。
- 不执行提权、PPL/反作弊/DRM 绕过、已有 PID 注入、内核挂钩，且绝不修改系统或目标的时区、注册表与环境变量。
- 窗口内零事件仅证明 `not_observed_in_window`，不证明应用不存在未触发的时区读取路径。
