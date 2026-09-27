# Analyzer V0.1 使用与构建

当前版本0.1.0，Windows 11 x64 CLI。按用户批准的R2+A1，85个验收ID通过，映射盘实机子场景不适用；详见 [Completion Report](COMPLETION_REPORT.md)。

## 本机使用

在 PowerShell 中：

```powershell
$analyzer = './dist/Analyzer-0.1.0-win-x64/analyzer.exe'
& $analyzer --help
& $analyzer analyze 'C:\Path\App.exe'
& $analyzer analyze 'C:\Path\App.exe' --json
& $analyzer analyze 'C:\Path\App.exe' --json --output '.\new-report.json'
& $analyzer analyze 'C:\Path\App.exe' --json --verbose
```

输入须为有权读取的本地普通 EXE；支持中文、空格及长路径，最大1 GiB。网络、设备、ADS、重解析/占位路径与 DLL 输入会拒绝。分析只读静态信息，不启动目标。

--output 父目录必须存在，报告必须是新文件；不覆盖已有内容，不允许目标或固定签名位置。--json 输出单个 UTF-8 JSON；--verbose 细节写入 stderr。报告包含本地路径/版本/hash，分享前自行检查敏感内容。

退出码：0表示 complete 或 partial，2参数错误，3输入I/O，4类型/PE/导入结构或范围错误，5内部错误，6输出失败。自动化必须检查 analysis.status；退出0不等于完成全部静态步骤，更不等于观察到运行行为。致命分析失败不提交 --output；组合输出提交失败时 stdout 不输出成功 JSON。

framework 是规则推断，分数是启发式支持强度，不是正确概率；普通导入不证明调用。runtimeArchitecture/processModel 固定unknown；timezoneSources只有unknown/possible；recommendedAdapters=[]。

## 构建复现

工具锁定见 [toolchain.lock.json](toolchain.lock.json)，依赖及许可见 [dependencies.lock.json](dependencies.lock.json)。本机必需工具已补齐。另一台机器需安装 Visual Studio Build Tools 2022 的 x86/x64 C++、Windows SDK 26100，使用工具目录14.44.35207、SDK目录10.0.26100.0，并具备PowerShell 7与MSVC运行库。Ninja不必安装。

官方便携 CMake 4.4.3 由以下脚本按固定URL/SHA256获取；只下载构建工具，不用于产品运行：

```powershell
./tools/SetupCMake.ps1
./tools/BuildAndTest.ps1
```

不传目录时，构建和证据分别进入 build/acceptance-时间戳、artifacts/acceptance-时间戳。脚本自动构造并编译夹具，运行CTest；不需要手动启动样本。可明确指定一对不存在的新目录；不要复用已经存在的BuildRoot。

```powershell
./tools/BuildAndTest.ps1 -BuildRoot build/my-run -EvidenceRoot artifacts/my-run
./tools/AuditEvidence.ps1 -BuildRoot build/my-run -EvidenceRoot artifacts/my-run
./tools/FinalizeAcceptance.ps1 -BuildRoot build/my-run -EvidenceRoot artifacts/my-run
```

仅构建产品：

```powershell
$cmake = './tools/toolchain/cmake-4.4.3-windows-x86_64/bin/cmake.exe'
& $cmake -S . -B build/product -G 'Visual Studio 17 2022' -A x64 -T 'version=14.44.35207' -DCMAKE_SYSTEM_VERSION=10.0.26100.0 -DBUILD_TESTING=OFF
& $cmake --build build/product --config Release
```

普通测试需要由BuildAndTest准备的同级fixtures-x64/fixtures-x86。不要仅启动未准备夹具的core测试，然后把缺夹具误认为产品解析失败。

CTest通过只说明可执行测试组通过，仍需依赖审计和逐ID矩阵。当前R2+A1允许无现成映射盘时仅该子场景NOT_APPLICABLE；其他拒绝场景仍必测。自有本地Offline属性夹具验证不可用文件拒绝，不承诺真实云提供商兼容性。完整批准记录见V0.1_CHANGE_A1.md。

测试仅操作自有目录；自有canary先由测试明确自检，再检查Analyzer没有执行它。部分预算和写入故障使用测试专用注入控制，不进入产品。性能计数器只监测测试自身进程。

## 已知构建环境事项

VS附带CMake 3.31.6-msvc6在本机完整验收配置中崩溃，最终使用官方4.4.3。失败与修复证据均保留。正式源码与依赖可离线构建；工具首次获取需网络。

本次不生成安装器、GUI、后台服务，不集成Frida、Detours、ETW tracing、injector、tracer、Adapter或DiE。提交报告后停在V0.1。
交付压缩包：[Analyzer-0.1.0-win-x64.zip](dist/Analyzer-0.1.0-win-x64.zip)。解压后在该目录打开PowerShell运行analyzer.exe；此CLI不提供双击GUI。包要求已安装MSVC x64运行库，本机已验证。
