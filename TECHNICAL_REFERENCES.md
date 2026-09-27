# 技术核实依据与适用范围

> 核实日期：2026-09-26。以下为官方文档/项目一手资料。
> 本文件只支撑明确的技术事实，不证明本项目已经实现或通过测试，也不代表本方案中的权重、预算是官方推荐值。

## 1. 原始方案来源

本次完整审查五份用户上传文档，依原 README 顺序阅读。文件原名及 SHA-256 见 SOURCE_MANIFEST.json。

原文是本任务的范围依据；外部资料用于核实关键实现假设。若 R2 主动改变原决策，会在 REVIEW_AND_CHANGES 中列出，不将新建议伪装成原文要求。

## 2. 官方技术资料

### S01 — Microsoft PE/COFF 格式

[PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

支持：PE 头、Machine 类型、PE32/PE32+、RVA 与文件偏移、普通/延迟导入为不同结构等格式事实。

本方案据此要求有界读取、位宽分离和保留原始 Machine。1 GiB、96 节及导入数量等处理上限是 R2 产品预算，不应理解为本文列出的所有合法格式限制。

### S02 — Electron 应用分发

[Application Packaging](https://www.electronjs.org/docs/latest/tutorial/application-distribution)

支持：Electron 可将应用放在 resources/app，或用 resources/app.asar 打包；可重命名 EXE。

不能推出：发现 app.asar 或 chrome_elf 文件名就能认证一个应用是 Electron。R2 的加权、锚点和中低置信度策略属于工程推断。

### S03 — .NET PlatformTarget

[C# compiler output options / PlatformTarget](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/output#platformtarget)

支持：AnyCPU、32-bit preferred、指定平台以及运行宿主会影响托管程序运行模式。

本方案据此分开 PE 文件头架构和实际进程架构；不要求 V0.1 从静态信息保证最终运行位数。

### S04 — .NET 单文件部署

[Single-file deployment](https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview)

支持：单文件部署可包含依赖与运行配置，部署形态不总是松散文件布局。

由此推断：没有常见 sidecar 或某个 EXE 上没有可见 CLR 头，不足以全面排除 .NET。R2 不因此增加单文件解包。

### S05 — Chromium Embedded Framework

[CEF official repository](https://github.com/chromiumembedded/cef)

支持：CEF 用于在第三方应用中嵌入 Chromium；它与 Electron 不是同一应用分发框架。

本方案增加 Chromium/CEF 与 Electron 的区分，允许混合候选。libcef 文件/导入匹配仍是静态线索，不是完整技术栈认证。

### S06 — 通用注册表查询 API

[RegQueryValueExW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexw)

支持：该 API 从指定注册表项/值读取数据，不是时区专用 API。

因此仅有其导入名称不能证明读取时区键；V0.1 registry 保持 unknown。R2 不采集任何真实注册表运行事件。

### S07 — 显式时区与系统当前时区

[SystemTimeToTzSpecificLocalTime](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/nf-timezoneapi-systemtimetotzspecificlocaltime)

支持：调用方可指定时区结构；参数为 NULL 时使用当前活动时区。

因此“导入/调用了转换函数”与“依赖系统默认时区”必须分开。未来追踪仍需关注参数和覆盖场景，而不是仅根据函数名决定适配。

### S08 — Tool Help 快照

[CreateToolhelp32Snapshot](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot)

支持：该 API 获取快照；32/64 位模块枚举存在差异，模块变化可能导致失败，部分受限进程不可访问。

R2 曾用 module_present_in_snapshot 作概念示例；V0.2 revision3 实际枚举为 module_observed / process_observed，不把它包装成无遗漏 module_load 历史。有限重试、会话范围和 PID 身份约束是项目设计。

### S09 — Microsoft Detours

[Detours Overview](https://github.com/microsoft/Detours/wiki/Overview)

支持：Detours 动态修改内存中的函数指令，用 trampoline 调用原函数。

不能推出：保持原返回值就绝对不会影响进程。R2 将 fail-open 表述为风险控制目标，并给生产后端替换设置选型门槛。

### S10 — Frida API

[Frida JavaScript API / Interceptor](https://frida.re/docs/javascript-api/#interceptor)

支持：Interceptor 能对调用插入回调，回调有开销，参数/返回值存在访问和修改能力。

R2 仅把它列为未来追踪原型候选，禁止在 V0.1 安装集成。禁止修改返回值是本项目规范，不是 Frida 自动提供的保证。

### S11 — Windows 模块加载

[LoadLibraryExW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)

支持：加载方式与标志会影响是否映射为数据、解析依赖或执行初始化。

R2 的保守边界是：不通过加载/执行目标代码做静态识别；允许规格明确列出的系统版本资源查询，不自行引入任意 target LoadLibrary 路径。

### S12 — 文件打开与共享语义

[CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)

支持：Windows 文件共享访问、只读打开、删除/写入共享、路径命名、重解析点相关标志有具体语义。

R2 的稳定读取策略和错误处理以此为基础，但不宣称能构成整个应用目录的事务快照。也不把正常文件只读分析称为完全无 I/O 副作用。

### S13 — Windows 版本元数据

[GetFileVersionInfoW](https://learn.microsoft.com/en-us/windows/win32/api/winver/nf-winver-getfileversioninfow)

支持：版本信息可包含来自语言中性二进制与 MUI 文件的内容，返回的资源信息不一定全来自主 EXE 相同字节区域。

R2 要求记录资源来源、语言和身份检查，避免把 OS 资源查询结果错误地归为完整文件 hash 覆盖的独立事实。

### S14 — 重解析点

[Reparse Points](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points)

支持：重解析机制可能改变路径解析。仅有“扫描层数不多”不等于无法离开预期位置。

R2 默认跳过/拒绝相关路径，是为缩小 V0.1 范围而做的保守兼容性取舍，不声称所有重解析点都恶意。

### S15 — Electron 进程模型

[Process Model](https://www.electronjs.org/docs/latest/tutorial/process-model)

支持：Electron 的进程模型与 Node.js/Chromium 相关，存在不同进程职责。

由 Electron 候选给出 node/icu possible 是本方案的静态提示规则，不是证明选中 EXE、每个 renderer 或具体页面实际使用了哪条时区路径。

## 3. 明确不是资料事实的内容

以下是 R2 制定的工程决策，不是官方推荐值。其中 V0.1/V0.2 内容现已实现并有测试证据，未来生产后端策略仍未实施；实绩以 Completion Report 为准：

- C++20/MSVC/CMake 的具体项目组织、固定清单扫描策略。
- 分类分数、组上限、0.60 选择阈值、0.95 封顶和 mixed 算法。
- schemaRevision、状态枚举、证据 ID 格式与 CLI 退出码。
- 文件/导入/资源预算、30 秒外层测试超时和 128 MiB 内存门槛。
- M0–M6 工作包、85 个必测编号及其覆盖范围。
- Detours 作为生产候选而不是无条件替换的升级策略。

官方文档能帮助校正假设，但不能替代对实际 Analyzer、Windows 环境和真实应用的验证。
