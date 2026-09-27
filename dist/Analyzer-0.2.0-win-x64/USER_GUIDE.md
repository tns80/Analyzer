# Analyzer V0.2 使用说明

产品：Windows x64 命令行程序。静态分析 x86/x64 EXE，观察已运行的普通 Windows 进程；需已安装兼容 Visual C++ 14.x runtime。开发验证使用 14.44.35211.0，无新增第三方运行依赖。

## 使用
在 analyzer.exe 所在目录打开终端：

```powershell
.\analyzer.exe --version
.\analyzer.exe analyze 'C:\Apps\Example\Example.exe' --json --output 'static-new.json'
.\analyzer.exe observe --pid 1234 --json --output 'runtime-new.json'
.\analyzer.exe observe --exe 'C:\Apps\Example\Example.exe' --pid 1234 --json --output 'combined-new.json'
.\analyzer.exe observe --baseline 'saved-v0.1.json' --pid 1234 --json --output 'baseline-runtime-new.json'
```

将示例路径和 PID 换成自己的实际值。用户自行启动应用；Analyzer 不会启动程序。只按完整 EXE 路径选择运行实例时可以省略 --pid；同路径多实例会要求明确 PID。不要按进程名称猜实例。使用 --baseline 时不能同时 --exe；基线只读，当前磁盘 EXE 必须与基线 SHA256 一致。

默认采集 3 次、间隔 250ms。可指定 --cycles 1..20 和 --interval-ms 0..1000，累计等待最多 10 秒。额外时间取决于 Windows API 和静态文件读取。--verbose 将诊断写入 stderr；--json 的 stdout 保持单个 UTF-8 JSON。--output 只创建新文件，拒绝覆盖。

## 理解结果

- application.architecture 是文件 PE 架构；runtimeArchitecture 是实际 root 进程架构。
- runtimeObservation.processes 的 id 使用 PID+创建时间；parentId 给出被验证的树关系。每周期可重复同一身份。
- modules 和 events 表达某次快照存在。模块架构当前为 unknown 并注明原因。模块存在不证明 API 调用或时区读取。
- evidence 同时保留 source=static 和 source=runtime。--baseline 的 staticBaseline 保存原 JSON 完整内容。
- comparisons 的 observed_module 表示匹配到了模块记录；exact_path 和 name_only 的证明强度不同。not_observed 不是不存在/未加载，unknown 表示观察不完整。
- status=complete 只表示配置窗口内采集操作完成，不代表没有漏掉短进程。partial 保留已成功取得的事实。ACCESS_DENIED、PROCESS_EXITED、NOT_OBSERVED、UNKNOWN 都不能解释成 NONE。
- 夸克基线已有的 VERSION_INVALID 不会被运行观察掩盖；静态 partial 加运行 complete，总报告仍 partial。

退出码：0 成功或 partial（检查 JSON 状态）；2 参数；3 文件 I/O/基线；4 PE；5 内部错误；6 导出；7 运行观察完全失败。失败的 observe 报告也可 --output 导出。analyze 原失败不导出的行为保持。

## 范围

无需管理员。拒绝访问就记录失败，不提权、不绕过保护。没有启动器、API/Registry Trace、ETW、Frida、Detours、注入、内存读写、挂钩、环境或时区修改、Adapter。所有用户基线文件保持不变。V0.2 完成后停止；READY FOR V0.3 REVIEW 也不是 V0.3 实施授权。

## 开发复现

使用 tools/BuildAndTest.ps1 指定新的 BuildRoot/EvidenceRoot，执行原六组测试、两组运行测试和报告契约测试（共九组）。运行集成中的原版对照程序位于 build/v0.2-n0-static/analyzer/Release/analyzer.exe，来自 N0 修改前干净构建；完整工作区保留了这个二进制、其构建日志和源文件快照。三份用户基线文件的实际应用测试由 tools/ObserveBaselineSamples.ps1 对已有运行实例执行，不自动启动应用。全部验收与逐项证据见 V0.2_COMPLETION_REPORT.md。

补充基线输入拒绝测试：`tests/runtime_invalid.ps1 -Analyzer <实际EXE> -EvidenceDir <新目录>`。真实应用比较后可再次运行 tools/ValidateV02Reports.ps1。tools/AuditV02.ps1 要求对编译器 CRT 自身安全失败导入作与当前二进制 hash 绑定的人工审查，不能拿另一版产品的 CRT_IMPORT_REVIEW.json 冒充当前审查。最终实例在 artifacts/v0.2/release2。
