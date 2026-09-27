# M0 基线核对结果

执行模式 IMPLEMENT_V0_1；批准基线 R2；日期 2026-09-26。
M0 状态：PASS。此结果仅针对 M0，85 项产品验收仍 NOT_RUN。

## 1. 真实工具版本
| 工具 | 版本 | 状态 |
|---|---|---|
| Visual Studio Build Tools 2022 | 17.14.41 / installation 17.14.37710.0 | 本次安装成功，无重启要求 |
| MSVC C++ | 19.44.35229.0，工具目录 14.44.35207 | x64 C++20 构建 PASS |
| MSBuild | 17.14.60+43b635718 | 已用于实际构建 |
| Windows SDK | 目标目录 10.0.26100.0；rc.exe 10.0.26100.7705 | 已安装并链接 bcrypt/version |
| CMake / CTest | 3.31.6-msvc6 | 构建/测试已运行 |
| Git | 2.53.0.windows.3 | 原已安装 |
| Ninja（可选） | 1.12.1 | CMake 组件附带，本次使用 VS generator |
| nlohmann/json | 3.12.0 / MIT | vendored，编译/往返序列化验证 PASS |
| doctest | 2.4.12 / MIT | vendored，仅测试使用，PASS |

## 2. 缺失与实际安装
初始缺失 MSVC、Windows SDK、CMake；现已补齐，无已知缺失的 V0.1 必需工具。
只选择 x86/x64 C++、SDK、CMake 组件及安装器要求的传递组件；未安装 Frida、Detours、ETW 采集、injector、runtime tracer、Adapter 或 DiE。
下载与安装日志见 buildtools-install.log。无需完整 VS IDE。

## 3. 依赖锁定
见 dependencies.lock.json，包含固定 tag URL、版本、实际文件 SHA256、用途、MIT 许可证路径。
JSON header SHA256 aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63。
doctest header SHA256 94029a7d32da24a56249658147dbd2b33ff0b9ed665295cbbaf19aafff5b0ced。
CMake 使用现装 3.31.6-msvc6；构建复现应选择本记录 MSVC/SDK，不能静默追随 latest。

## 4. 最小构建
源码：tools/m0-smoke/CMakeLists.txt 和 main.cpp。
命令：cmake -S tools/m0-smoke -B build/m0-smoke -G "Visual Studio 17 2022" -A x64；cmake --build build/m0-smoke --config Release；ctest --test-dir build/m0-smoke -C Release --output-on-failure。
实际结果：配置 PASS、Release 编译 PASS、CTest 1/1 PASS（0.06 秒）；C++20 span/concept、JSON 往返、CNG provider、Windows version API 链接。
证据：configure.log、build.log、ctest.log、vs-installation.json。
这不是 TEST-BUILD-001/002 的最终产品验收，不是完整 Analyzer 构建。

## 5. 仓库、契约和计划
初始仓库无 commit/remote，10 份未跟踪文档；未发现源码、历史报告或本地消费者。原始文档保留；批准基线 hashes 另存。
未发现当前仓库的已发布 schema 冲突；不推断外部仓库状态。
CONTRACT_CHECKLIST.md 覆盖全部必需字段并描述 complete/partial/failed 三类预期。
TEST_FIXTURE_PLAN.csv 包含全部 85 个唯一必测 ID，状态全部 NOT_RUN，夹具 hash 待实际构造后计算。
性能环境/方法见 ENVIRONMENT_PLAN.md，尚无性能验收结论。

## 6. 后续门禁
工具链、当前仓库与报告契约核对未发现 M0 阻塞；后续按已授权 M1→M6 顺序实施。
默认命令沙箱 CryptUnprotectData 故障仍存在；已审批的外部执行通道可正常工作，当前令牌为 Medium Integrity。
V0.1 产品和其 85 项验收尚未完成。不得自动进入 V0.2。
## 最终交付补充（不改写 M0 历史）
最终工具链改用官方 CMake/CTest 4.4.3，理由及锁定见 ../../COMPLETION_REPORT.md 和 ../../toolchain.lock.json。最终矩阵 84 PASS / 1 BLOCKED；M0 PASS 不表示 M6 已满足。
