# Analyzer 0.1.0 — Windows x64

这是命令行工具。在本目录打开 PowerShell 后使用：

```powershell
./analyzer.exe --help
./analyzer.exe analyze 'C:\Path\App.exe'
./analyzer.exe analyze 'C:\Path\App.exe' --json --output '.\new-report.json'
```

要求：Windows 11 x64，已安装 Microsoft Visual C++ x64 运行库（本机构建测试版本14.44.35211.0）。此包不附带安装器或运行库安装程序。

仅分析有权读取的本地普通EXE，不启动被分析程序。拒绝网络、设备、ADS、重解析和不可用占位文件；不需要映射网络盘。--output父目录须存在、文件须是新文件，不覆盖输入或已有报告。

退出码0可表示complete或partial，自动化必须检查analysis.status。2参数错误，3输入I/O，4映像格式/范围错误，5内部错误，6输出失败。JSON为UTF-8；--verbose细节写stderr。

schemaVersion=1 / schemaRevision=2 / rulesetVersion=0.1-r2。
框架分数是启发式分数，不是概率；导入不证明实际调用。报告含本地路径/hash，分享前自行检查。

验收基线R2+A1：85个ID通过；缺少现成映射盘的实机场景按用户批准不适用。该子场景没有被记成实机PASS。产品仍拒绝网络路径。

第三方编译期依赖：nlohmann/json 3.12.0 (MIT)，许可附在本包。doctest只用于测试，不进入产品。
此构建不包含Frida、Detours、ETW tracing、注入、runtime tracer、DiE或Environment Adapter。没有V0.2实现。