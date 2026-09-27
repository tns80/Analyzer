# V0.2 范围审查

2026-09-27。当前仅 Runtime Observer 授权。

analyze 继续进入原 File/PE/import/metadata/directory/rules/export。core.cpp 仅扩展 envelope；pe.cpp、collect.cpp、directory.cpp、rules.cpp、output.cpp、core.h 与 N0 文件 hash 相同。static-only 不进入 observe，空运行封套不打开进程。

observe 仅使用 PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE、GetProcessTimes、QueryFullProcessImageNameW、IsWow64Process2、WaitForSingleObject(handle,0) 和 Tool Help Process32/Module32 快照。没有 VM_READ/WRITE/ALL_ACCESS、debug privilege、提权、权限修改或保护绕过。身份由 PID、creation time 和路径绑定，root 不重新绑定；无法验证的父关系不扩展。

没有启动目标、目标 LoadLibrary、注入、远程内存、暂停/恢复、API/Registry Trace、ETW、Frida、Detours、Adapter、环境/时区/注册表修改。源代码扫描保留对 TerminateProcess 的无条件禁止；二进制唯一该导入调用来自 MSVC CRT __raise_securityfailure，只向 GetCurrentProcess() 传入 0xC0000409。已核对 MSVC gs_report.c 与唯一反汇编调用点，保存绑定当前产品/反汇编 SHA 的 CRT_IMPORT_REVIEW.json。原 V0.1 有同一导入；不是产品结束目标的能力，不通过移除编译器安全处理来“消除导入”。

Runtime Evidence/RuntimeEvent 只表达 snapshot presence。模块架构未知有原因；模块存在不等于 API 使用。原静态 Evidence 和基线报告不覆盖；比较结果只为 observed_module/not_observed/unknown。WOW64 重复模块在同一周期按完整观察键合并，跨周期保留记录。

测试 fixture 自行启动子进程/加载自己的测试 DLL，仅存在 tests，不链接到产品。故障 seam 只编译到测试库；无产品 CLI 开关。真实样本为已有运行实例，未启动真实应用。fixture 观察后自然退出且 exit0；实际令牌 medium integrity，无提权。报告只保留选定树，不采集命令行/环境/注册表。

局限：短进程可能遗漏；root 退出结束会话，不跟踪孤立子树；module snapshot 不是完整 load/unload 历史；路径/磁盘 hash 不证明内存映像身份；权限、路径截断和资源预算会产生 partial；未验证 ARM64 实机。均不会自动用 V0.3 技术补救。

审计证据：audit-results.json、source-forbidden-api-search.txt、observer-api-review.txt、product-imports.txt、product-dependencies.txt、product-disassembly.txt、CRT_IMPORT_REVIEW.json、baseline-integrity.csv、source-manifest.csv。审计未运行任何 API tracing。
