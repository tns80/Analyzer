# M0 环境与执行记录
日期：2026-09-26。用户明确批准 R2 并授权 IMPLEMENT_V0_1；只实施 V0.1。
已按 README 顺序完整读完全部 10 份文件。保留原文审查历史，不将历史 NOT_RUN 改写为已通过。

## 初始仓库事实
当前目录 .git 存在，master 尚无任何提交、无 remote；10 份基线文件均为 untracked。
工作区递归文件清单中未见产品源码、构建配置、实际报告、消费者或旧接口。
结论只覆盖当前仓库，不断言外部不存在代码。原有未跟踪文档须保留，不自动提交。

## 初始工具与测试平台
- Git 2.53.0.windows.3，来自 Codex bundled native runtime。
- ripgrep 15.2.0，辅助搜索。
- WinGet 1.29.380，安装工具。
- Windows 11 Pro 10.0.26200 x64。
- AMD Ryzen 5 5600X，物理内存 34267107328 bytes。
- 当前令牌 Medium Integrity，Administrators deny-only；不是提升管理员终端。
- 初查 PATH、默认安装目录与卸载记录未发现 VS/MSVC、Windows SDK、CMake/Ninja。
- PowerShell 正常沙箱无法启动，CryptUnprotectData 2148073483；受审批沙箱外调用成功，未更改安全设置。

## 必需安装与依赖
选择 Build Tools 2022 17.14.41，仅添加 x86/x64 C++、Windows 11 SDK 26100 与 CMake 工具组件及它们必需的传递组件。
安装器 SHA256：37bb0fb429d163ecebd272a865d11a37b906d152bef960da2ddb29c2e2fd6eeb（WinGet 已验证）。
MSVC/SDK/CMake 的最终实际版本必须在安装完成和编译后填入工具链记录，不能以目录计划代替安装成功。
Ninja 可由 CMake 组件附带；没有也可用 Visual Studio generator，不单独要求安装。
无需完整 Visual Studio IDE、额外 Git、Qt/Electron/JRE、.NET SDK、Python 或包管理框架。
JSON：nlohmann/json v3.12.0，MIT，产品编译期依赖。
测试：doctest v2.4.12，MIT，测试专用；CTest 使用所安装 CMake 同版本。
源码和许可证已从固定 tag 下载并在 dependencies.lock.json 锁 SHA256；不使用 latest。
构建工具安装会联网；vendored 依赖的后续构建可离线；产品不得主动联网。

## 测试环境计划
Windows x64 Release，CMake/CTest，单例外层 30 秒。
Native 夹具用已装 x64/x86 MSVC 编译；版本资源用 Windows SDK rc；PE 边界由自有 C++ 构造器产生。
权限/联接操作仅测试自有目录；标准用户令牌另行记录。
性能 100 MiB 以内、5000 imports 以内，三次冷/热条件、峰值 private bytes <=128 MiB、同一进程 100 次资源检查；当前均 NOT_RUN。
完整逐 ID 计划见 TEST_FIXTURE_PLAN.csv。未运行夹具不填写字节 hash。

## 阶段门禁
M0 构建验证与安装尚待完成时不得进入 M1。
未安装/集成 Frida、Detours、ETW tracing、injector、tracer、Adapter 或 DiE。
