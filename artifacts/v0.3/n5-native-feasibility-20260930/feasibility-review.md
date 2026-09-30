# N5 native initialization/import feasibility review

2026-09-30. **结论：当前批准的 pinned native route 在本机无法同时保持初始化语义和 JS 前 UCRT absent。N5 继续 BLOCKED；N6 NOT_STARTED。** 本次无新的 target attach、native rebuild、commit 或 push。下一步是明确的 [requirement/backend conflict review](requirement-backend-conflict.md)，不是采用 delay-load 后直接试运行。

## 事实边界与输入

HEAD `ec0f5c6b6d50920b8a1486c6d17bfc385687c0ae`，分支 `v0.3-s1.2`；恢复并保留 dirty N5 工作树。旧 N5 evidence、已审计 native/worker/host/fixtures 和 frozen thresholds 未改；没有读取 backup branch。原 [loader diagnosis](../n5-20260930/loader-diagnosis/result.json)、[175-record native manifest](../n5-20260930/native/validated-build-manifest.json)、[299-record pre-attach gate](../n5-20260930/pre-attach-gate.json) 作为已存在的证据，不重复执行 N2–N4/PB 或实际 attach。

Core `0602e5dca4c9d7be6098fc319edf978724dabeab`，Gum `22e077120358a49b26e32110a6e2b8e80f1ed7f1`，releng `963fe3826f861a7d844d235957f2f13738e3a73b`；SDK GLib 的 `releng/deps.toml` pin 为 `129e8d998936cdd47be41d25d3ffd1294c26a920`。只把该 commit 的必要源文件保存为独立 [review source](review-source-lock.json)，没有替换 SDK 或修改 pinned checkout。实际已构建的 /MT x64/x86 GIO archives 和对象也分别核实。

[actual-link-inputs.json](actual-link-inputs.json) 保存两种架构真实 Ninja 编译命令和 response-expanded agent link command，包括原始 objects/static libraries、/DLL、/MT 对象来源及 linker flags。`ninja -t commands/compdb` 只读取构建图；没有调用 compile/link target。早期 collector 对 response file/rule 名的假设被实际 `c_LINKER_RSP` 修正；这不是 native build 失败。

## 1. 精确导入依赖图

[precise-import-graph.json](precise-import-graph.json) 直接解析实际 PE normal-import directory、delay-import directory 与 TLS directory，并保存每个相关文件 SHA256。两种 agent 均有 **9** 个 normal DLL imports，当前 delay-import directory 为空。旧摘要的 case-sensitive 文本匹配漏掉了大写扩展名 `PSAPI.DLL`；原始 dumpbin 报告正确，旧文件保留，本报告补正枚举。

| agent 直接 import（x64/x86 相同） | 通向 UCRT 的启动图 / 实际导入函数 |
|---|---|
| SHLWAPI.dll | normal import → CRT runtime/private/string contracts → ucrtbase.dll；agent 引用 StrRetToStrW |
| DNSAPI.dll | normal import → CRT time/string/runtime/private contracts → ucrtbase.dll；DnsQuery_A、DnsFree |
| WS2_32.dll | normal import → CRT string/runtime/private contracts → ucrtbase.dll；包括 WSAStartup ordinal 115 |
| SHELL32.dll | normal import → CRT string/runtime/private/time contracts → ucrtbase.dll；SHGetSpecialFolderLocation、SHGetPathFromIDListW、SHBindToParent、SHGetDesktopFolder、SHFileOperationW |
| ole32.dll | normal import → CRT string/runtime/private contracts → ucrtbase.dll；CoTaskMemFree |
| USER32.dll | normal import → GDI32.dll → api-ms-win-gdi-internal-uap-l1-1-0 → gdi32full.dll → CRT string contract → ucrtbase.dll；PeekMessageA、MsgWaitForMultipleObjectsEx、MessageBoxW |
| PSAPI.DLL | EnumProcessModules、GetModuleInformation、GetModuleBaseNameA；当前 normal/default graph 未发现 CRT chain |
| ADVAPI32.dll | 当前用户 token/SID、其他保留的 GIO/security imports；当前 normal/default graph 未发现 CRT chain |
| KERNEL32.dll | 系统查询、线程/TLS/内存/句柄/pipe 等；当前 normal/default graph 未发现 CRT chain |

前五条由实际系统 DLL 的 **normal** import table 直接证明，不把它们自身的 delay imports 混入启动图。USER32 的 GDI API-set host 来自本机 `apisetschema.dll` v6 metadata；其 default mapping 与 importer alternatives 均保留。图不是实际加载顺序跟踪，也不证明所有动态调用/forwarder 行为。

[API-set mapping record](apiset-own-process-mapping.json) 有一个真实限制：已安装 SDK 声明了 GetApiSetModuleBaseName，但该函数在本机每次返回 `E_NOTIMPL (0x80004001)`，不能宣称该查询成功。审查改为读取本机 namespace 的实际 default metadata，并用 **审查进程自身**已加载模块的 GetModuleHandleW/GetModuleFileNameW 结果交叉核对可用条目，包括四个 CRT contracts；没有加载被查询的 host DLL，没有目标 handle/远程内存读取。没有把该私有 metadata parser 加进产品 resolver。namespace mapping 是本机 OS 的静态事实；不是新的 x86 runtime 查询或 REAL_OS attach。

[winsock-ordinal-proof.json](winsock-ordinal-proof.json) 核实 System32 与 SysWOW64 的 actual exports：ordinal 115 都是 WSAStartup。不是从 API 名猜测 agent 的 ordinal import。

## 2. 必需 startup reachability：link-only 方案的决定性反例

实际 pinned 路径为：

```text
frida_agent_main
→ Runner.create_and_run / Environment._init
→ setup_connection_with_transport_uri (Windows pipe)
→ setup_connection_with_stream
→ g_dbus_connection_new
→ _g_dbus_initialize
→ ensure_required_types
→ g_socket_get_type (G_TYPE_SOCKET prelude)
→ g_networking_init
→ WSAStartup
→ WS2_32 normal CRT imports
→ ucrtbase.dll
```

Windows pipe 避免实际 socket transport，但 **没有避免 GDBus 对 GSocket 的一次性类型 warmup**。这是固定 GLib 中用于类型初始化并发问题的显式初始化动作，不是只在实际 socket 连接时触发。关闭 Frida socket/remote backends 不会删除这条已编入本次 agent 的 GIO 路径。JS 的创建/装载依赖这条连接先成功；不能把它随意挪到 profile 后。

依据不只来自 upstream 文本：[compiled-startup-chain.json](compiled-startup-chain.json) 与 [extracted-objects.json](object-review/extracted-objects.json) 核实了 **两种实际 SDK archives** 中四类 COFF objects 的 disassembly/relocations：

| 实际对象 | x64 与 x86 均保留的调用 |
|---|---|
| gdbusconnection.c.obj | g_dbus_connection_new → _g_dbus_initialize |
| gdbusprivate.c.obj | ensure_required_types → g_socket_get_type；_g_dbus_initialize 调用 ensure_required_types |
| gsocket.c.obj | g_socket_get_type → g_networking_init |
| gnetworking.c.obj | g_networking_init → `__imp_WSAStartup` / `__imp__WSAStartup@8` |

生成的 agent C 在 `setup_connection_with_stream_co` 中调用 g_dbus_connection_new；真实 link inputs 保留这些 SDK archives。没有重新编译它们，也没有执行提取的对象。

KERNEL32 是 CRT/线程/TLS/pipe 必需系统依赖；PSAPI 用于 Gum 的 loaded-module registry/enumeration；ADVAPI32 的 token/SID 查询在 Windows EXTERNAL authentication 路径中需要，均保留原读权限。**WS2_32 已被证明在 pre-JS 成功启动路线上必需。** DNS/shell/COM/UI imports 可由 resolver、文件/目录/shell、message polling、fatal logging 等条件路径引入；已找到对应代码。没有逐一运行它们，也不宣称所有 constructor、异常或扩展路径永远不会调用这些 DLL。即便假设其余五个 CRT-bearing imports 都可安全推迟，必需的 WSAStartup 一条就足以否定 UCRT-absent 条件。

## 3. DllMain、TLS、constructors、helper 审查

- 已安装固定 MSVC `dll_dllmain.cpp` 的 DLL_PROCESS_ATTACH 路径调用 `_initterm_e(__xi_a,__xi_z)`、`_initterm(__xc_a,__xc_z)`，并处理动态 TLS init；这些发生在 DLL 初始化上下文。不能把 constructors 当成 loader lock 之外的普通启动代码。
- 固定 GLib static build 使用 `.CRT$XLB` 的 glib_tls_callback；PROCESS_ATTACH 记录模块，THREAD_DETACH 可进入 thread cleanup。两种 actual agent 都有非空 TLS directory，各一条 callback RVA 已记录。[initializer-objects.json](initializer-objects.json) 核实两种实际 glib-init objects 有 glib_tls_callback、无 DllMain，而两种 giomodule objects 都无 DllMain。GIO 的普通 DLL DllMain 在 `DLL_EXPORT` 下；不是本次 static GIO 初始化入口。不能由共享 DLL 源片段推断 static build 会执行它。
- MSVC Windows libc-shim 通过 `_frida_agent_environment_init` 显式调用 gum_init_embedded，后者依次初始化 GLib/GObject/heap/TLS/interceptor。`tools/modulate.py` 对 MZ 文件只复制，不会重新排序 PE constructors；其 ELF/Mach-O constructor 参数不能当成 Windows 顺序保证。
- 固定 MSVC delayhlp.cpp/delayimp.h 与两种 delayimp.lib 已保存路径/hash。默认 `__delayLoadHelper2` 会在首次调用时执行 LoadLibraryEx/GetProcAddress、处理失败 SEH、设置 IAT/handle。没有自定义 notification/failure hook、替代 helper 或 alternate DLL fallback。默认 helper 的竞态 refcount 平衡行为不能用作强制卸载 UCRT 的许可。
- [Microsoft delay-load 文档](https://learn.microsoft.com/en-us/cpp/build/reference/linker-support-for-delay-loaded-dlls?view=msvc-170) 明确限制 DLL entry 初始化期间使用 delayed entry points，并不支持 delay-loading Kernel32；[DllMain 文档](https://learn.microsoft.com/en-us/windows/win32/dlls/dllmain) 的 loader-lock 限制也适用于 initializer/constructor。这些是候选方案的约束，没有被当成已验证的安全结论。

本审查 **没有认证一个 delay-load 候选的全部 DllMain/TLS/constructor safety**，因为它先在必需 pre-JS 路径上被反证淘汰。TLS RVA 不冒充函数级 runtime observation；源路径/disassembly 与实际旧诊断的证据等级分开。

## 4. 候选 link recipe 与静态可行性结论

[candidate-link-review.json](candidate-link-review.json) 保存两种架构的具体 **未采用** link-only 候选：保持原 source/objects/static libs/ABI/entry/TLS/constructor/policy，追加固定六个 `/DELAYLOAD`（SHLWAPI、DNSAPI、WS2_32、USER32、SHELL32、ole32）、`/DELAY:NOBIND` 和 pinned MSVC 对应架构 delayimp.lib。不延迟 Kernel32，不添加 `/DELAY:UNLOAD`，不用自定义 helper、替换函数或另一个 backend。没有修改 ConfigureFridaPolicy、source lock、patch 或 native binary。

候选构建状态 **NOT_RUN**，UCRT-absent prerequisite **BLOCKED**：即使正常链接成功、eager CRT graph 被切断，首次 WSAStartup 在同一 pre-JS bootstrap 中必然触发 delayed WS2_32 load，随即加载其 normal CRT dependencies。所以构建成功也不能使候选满足要求，没有理由进行新的目标实验。

其他 link-only 想法也无法合法消除该必要调用：现有 /MT 已落实；/OPT:REF 不得删除保留函数的可观察副作用；调整 embedded/installed packaging 不改变 GDBus warmup；移除网络 import library会留下必需未解析引用；替换 WSAStartup/g_networking_init、删除 GSocket warmup、提前/延后 GDBus、重编改语义 GLib 或改 transport 都不符合“source/policy/initialization semantics 不变”。

因此不是“所有 Frida/Windows 组合都永远不能做到”，而是 **本机 system DLL graph + 当前固定 source/SDK + 原 initialization semantics** 下没有满足条件的 constrained link-only/build route。解决冲突必须显式选择需求或 backend/依赖路线的审查方向，本次不自行选择。

## 停止状态

N5 BLOCKED；N6 NOT_STARTED。没有新的 REAL_OS acceptance，没有重新跑 N2/N3A/N3B/N4/PB，没有 altered assets 可用于解除 pre-attach gate。原 threshold freeze、contract、S1.2 和 safety policy 保持。所有已有 dirty N5 成果与历史 FAIL/PASS 都保留；本报告不等于 N5 complete checkpoint。
