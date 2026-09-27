# Analyzer V0.1 Completion Report

日期：2026-09-26。执行者：Codex，在本机 Windows 实际构建与测试。基线：用户批准的 R2 + 本次映射盘验收调整 A1，模式 IMPLEMENT_V0_1。软件版本 0.1.0；schemaVersion=1、schemaRevision=2；rulesetVersion=0.1-r2。

**结论：READY FOR V0.2 REVIEW。** V0.1 已按本次批准的 R2+A1 完成构建与验收：85 个 Test ID 均 PASS，0 FAIL/BLOCKED/NOT_RUN。映射盘实机子场景因用户明确排除环境前置要求而 NOT_APPLICABLE，不是实机通过。此结论只表示可供审查，未授权也未实施 V0.2。

## 交付包与本次调整

- [Windows x64 压缩包](dist/Analyzer-0.1.0-win-x64.zip)；[解压目录中的 analyzer.exe](dist/Analyzer-0.1.0-win-x64/analyzer.exe)。
- 包含可执行文件、命令行使用说明、JSON依赖许可及SHA256。已核对包内EXE与验收构建hash一致，实际执行 --version 成功。本机MSVC运行库已满足，包不附带运行库安装器。
- ZIP SHA256：`12a0b60a9c1c5f7a126d0f9ad3696b74d34609e00b7f4aa4e49802beccb49b69`。
- 本次只调整映射盘的验收环境要求，补充本地Offline属性拒绝测试，并重跑完整构建/验收。产品源码、报告契约、规则和依赖未改。
- [R2+A1 变更与批准记录](V0.1_CHANGE_A1.md)；[旧 Completion Report](COMPLETION_REPORT_PRE_A1.md)。
- 新增 tools/FinalizeAcceptance.ps1 将已执行结果及人工审查映射为85项矩阵；只有产品源码hash未变化且新测试/依赖审计通过，才沿用前次源码范围审查。

## 1. 实际实现与阶段记录

- M0：按 README 顺序完整阅读全部文件，核对授权、仓库、契约、工具与依赖；C++20 最小构建及 CTest 1/1 PASS。记录在 [M0_REPORT](artifacts/m0/M0_REPORT.md)。确认无 M0 工具链/schema/范围阻塞后，按 M1→M6 推进。
- M1：本地普通 EXE 路径验证、稳定只读句柄、完整 SHA256、有界 PE、Unicode CLI、统一文本/JSON 封套，并同步加入无效输入测试。
- M2：PE32/PE32+ 普通导入、名称/序号、去重排序、版本资源与语言来源、最小 CLR 结构校验、Machine 映射。延迟导入仅报告目录声明及 not_supported。
- M3：38 个固定路径元数据探测；区分不存在、目录、零字节、拒绝访问、重解析跳过及未执行。无递归或依赖图遍历。
- M4：冻结 R2 规则、组限额、直接锚点上限、Electron 父族抑制、mixed 最小分数、静态证据 ID 和评分来源；timezone 仅 unknown/possible，Adapter=[]。
- M5：--json/--output/--verbose/--help/--version，规定退出码，UTF-8 和控制字符转义，输出不覆盖、输入/签名位置保护及失败清理。范围与标准权限令牌运行审查通过。
- M6：最终干净构建、自动化回归、范围审查、独立 hash、样本、性能、矩阵及本报告已完成。按用户批准的 R2+A1，必测 ID 全部通过。

上述能力只读静态文件事实和有限配套线索；没有执行、加载或观察用户目标，不证明实际时区调用、进程架构或完整应用架构。

## 2. 仓库、变更文件与依赖

最初仓库：master 无 commit、无 remote，10 份 R2 文件为未跟踪；在当前工作区未发现旧源码、报告消费者或已发布 schema。没有覆盖历史接口，也不推断外部仓库不存在实现。未自动提交或推送；本交付仍是工作区文件。以 [最终源码 hash 清单](artifacts/release-v0.1-a1/source-manifest.csv) 和产物 hash 标识本次代码。

| 文件 | 用途 |
|---|---|
| src/core.h、core.cpp | 类型、文件输入、hash、封套、主分析流程、摘要 |
| src/pe.cpp、collect.cpp | PE/导入/CLR、证据和版本资源 |
| src/directory.cpp、rules.cpp | 固定探测和 R2 规则 |
| src/output.cpp、main.cpp | 安全导出与 CLI |
| CMakeLists.txt、dependencies.lock.json、toolchain.lock.json | C++20 工程、依赖及工具锁定 |
| tests/tests.cpp、native.cpp、metadata.rc、fixed.rc、canary.cpp、fixture-project/ | 受控解析/规则/资源/原生/自检夹具 |
| tests/filesystem.ps1、cli.ps1 | Windows 文件系统与 CLI/范围集成 |
| tests/performance.cpp、allocation_counter.cpp | 自身进程资源测量；计数器仅链接性能测试 |
| tests/acceptance-map.txt | 85 ID 到具体方法及实际结果的映射 |
| tools/BuildAndTest.ps1、SetupCMake.ps1、AuditEvidence.ps1、m0-smoke/ | 可重复构建、锁定工具获取、审计和最小验证 |
| third_party/ | 固定版本头文件及 MIT 许可证 |
| artifacts/m0…m6、acceptance-final* | 历史与最终日志；保留失败记录 |
| README.md、USER_GUIDE.md、COMPLETION_REPORT.md、.gitignore | 当前状态、使用方法、交付报告和本地产物排除 |

产品编译期 JSON 依赖为 **nlohmann/json 3.12.0 (MIT)**；测试框架为 **doctest 2.4.12 (MIT，仅测试)**。所有头文件/许可 SHA256 和固定 tag 来源见 [依赖锁](dependencies.lock.json)，构建前实际校验。Analyzer 运行时使用 Windows 系统库和 MSVC/UCRT；完整列表见 [最终二进制依赖](artifacts/release-v0.1-a1/product-dependencies.txt)。没有新加 Qt、Electron、JRE、.NET SDK、Python 或产品插件平台。

## 3. 工具链及最小/最终构建

| 工具 | 真实版本 / 处置 |
|---|---|
| Visual Studio Build Tools 2022 | 本次安装 17.14.41；installation 17.14.37710.0 |
| MSVC C++20 | 19.44.35229.0；固定工具目录 14.44.35207 |
| MSBuild | 17.14.60+43b635718 |
| Windows SDK | 固定目标 10.0.26100.0；rc.exe 10.0.26100.7705 |
| CMake / CTest | 最终锁定官方 4.4.3；M0 曾用 3.31.6-msvc6 |
| Git | 原已安装 2.53.0.windows.3 |
| Ninja，可选 | 1.12.1，VS CMake 组件附带；本次使用 VS generator |
| PowerShell | 7.6.5，运行测试脚本 |
| MSVC runtime DLL | 本机 14.44.35211.0；没有创建产品安装器 |

初始缺少 MSVC、Windows SDK、CMake；为 V0.1 实际安装了 Build Tools 的 x86/x64 C++、SDK 26100、CMake 组件及必要传递组件。后来补入官方便携 CMake 4.4.3。当前没有缺失的 V0.1 必需开发工具；缺少的是输入测试环境。无需完整 VS IDE；Ninja 不作为必需。

M0 最小验证真实运行了 C++20 span/concept、JSON 往返、doctest、CNG 和 version API 链接，配置/编译/CTest 1/1 PASS，见 artifacts/m0/configure.log、build.log、ctest.log。

最终干净构建命令（在仓库根目录、PowerShell 7）：

```powershell
./tools/BuildAndTest.ps1 -BuildRoot build/release-v0.1-a1 -EvidenceRoot artifacts/release-v0.1-a1
./tools/AuditEvidence.ps1 -BuildRoot build/release-v0.1-a1 -EvidenceRoot artifacts/release-v0.1-a1
```

重跑须使用新的 BuildRoot；脚本拒绝既有构建目录，不自动删除。构建固定 VS 2022、MSVC 14.44.35207、SDK 10.0.26100.0，生成 x86/x64 夹具、Windows x64 Release 产品及测试。后续构建使用已 vendored 依赖可离线；SetupCMake 的明确工具下载需要联网，与产品运行无关。

最终配置、编译 PASS；CTest **6/6 组通过，38.77 秒**。核心 **29/29 用例、1,392,559 断言通过**；这些断言大量来自逐报告契约校验，不等于同数量独立场景。文件系统与 CLI 各进程有 30 秒外层超时；核心/性能组各 30 秒，集成组 180 秒且内部单次仍为 30 秒。

- [配置日志](artifacts/release-v0.1-a1/configure.log)、[构建日志](artifacts/release-v0.1-a1/build.log)、[CTest 日志](artifacts/release-v0.1-a1/ctest.log)、[JUnit 结果](artifacts/release-v0.1-a1/ctest-results.xml)
- 产品：[analyzer.exe](build/release-v0.1-a1/analyzer/Release/analyzer.exe)
- 产品 SHA256：`6ab9cac198023df56e3f914b35fedec39882b583429e43172edc02455778a967`

工具异常记录：VS 附带 CMake 3.31.6-msvc6 在完整验收配置中重复以 0xc0000409 退出；根因未确定。官方 4.4.3 相同配置成功，之后两次干净构建与全部可执行测试组通过。保留 acceptance-final/acceptance-final2 失败日志及 artifacts/m6/toolchain 比较、官方 SHA 校验记录；不把失败历史改写为通过。官方 archive SHA256：`4d52ebab7193a698651639ed80d8d04fd903358843572cf44c7fd234cb7c26ab`。

## 4. 逐项验收与真实性

完整 [85 项验收矩阵](artifacts/release-v0.1-a1/ACCEPTANCE_MATRIX.md) / [详细 CSV](artifacts/release-v0.1-a1/acceptance-matrix.csv) 提供 Test ID、夹具/hash 索引、平台、方法、预期、实际、状态和证据；[分区汇总](artifacts/release-v0.1-a1/acceptance-summary.csv) 单独列出各区。13 个分区全部 PASS。映射盘子场景独立标为 NOT_APPLICABLE；其他 TEST-FILE-009 场景实际通过，详见 [批准变更](V0.1_CHANGE_A1.md)。标准权限实际运行单列 TEST-SCOPE-004=PASS。

[夹具清单](artifacts/release-v0.1-a1/fixture-manifest.csv) 包含 **488** 条编译/构造字节与性能样本记录；构造字节按 SHA256 归档，独立 PowerShell 再校验。夹具源码及每个用例的手工规格预期均可定位，不是用 Analyzer 输出反向生成 golden。[13 次实际报告 SHA256 独立比对](artifacts/release-v0.1-a1/independent-hashes.csv) 全部一致。所有夹具是自有受控构造/编译产物，不代表真实第三方框架可运行，也不代表市场应用识别准确率。

解析测试包括：每个头边界截断、坏偏移/宽度/RVA/重叠、畸形 CLR、普通/序号/OFT 缺省与绑定异常导入、完整目录范围、4096/4097 字节边界、1024 DLL/32768 符号/8 MiB 字符串预算、>1 GiB 与 DLL 输入、版本资源错误。安全行为包括：Unicode/长路径、共享冲突、权限拒绝、junction、设备/ADS/UNC、输出冲突及部分写入失败、canary、诱饵脚本/规则和导出失败封套。

三个故障模拟仅存在于测试库：版本 API 缓冲 >2 MiB、130 项计划在128项停止、报告部分写入后失败。正式产品固定38路径，没有故障开关。性能分配计数器也不进入产品。

[范围审查](artifacts/release-v0.1-a1/SCOPE_REVIEW.md) 附完整源码/导入检查及标准用户令牌证据。实际令牌为 Medium Integrity、Administrators deny-only；是管理员账户的未提升标准权限运行，不声称另建了非管理员账户。测试框架仅在自检步骤执行自有 canary；analyze 阶段标记未出现。ACL/junction 操作只作用于自有测试目录，产品没有该操作路径。

## 5. 行为与性能样本

实际保存的 [complete JSON](artifacts/release-v0.1-a1/samples/complete.json)、[partial JSON](artifacts/release-v0.1-a1/samples/partial.json)、[failed JSON](artifacts/release-v0.1-a1/samples/failed.json)、[文本摘要](artifacts/release-v0.1-a1/samples/summary.txt) 均来自最终 Windows 产品运行。

平台：Windows 11 Pro 10.0.26200 x64，AMD Ryzen 5 5600X，RAM 34,267,107,328 bytes。性能样本所在 C: 对应 **Fanxiang S790 4TB / NVMe**；样本是编译的 native_no_tz.exe 填充到 **104,857,600 bytes (100 MiB)**，普通导入少于5000，38固定探测。未执行此样本。

| 新进程轮次 | 首次 / 后续两次 (ms) | 全部103次范围 (ms) | 峰值 private commit (bytes) | 100次循环后 |
|---|---|---|---:|---|
| 1 | 90 / 95 / 94 | 90–107 | 2,347,008 | 句柄94；存活C++分配0 |
| 2 | 96 / 95 / 94 | 93–114 | 2,289,664 | 句柄94；存活C++分配0 |
| 3 | 99 / 100 / 101 | 93–116 | 2,363,392 | 句柄94；存活C++分配0 |

[性能1](artifacts/release-v0.1-a1/performance-1.json)、[性能2](artifacts/release-v0.1-a1/performance-2.json)、[性能3](artifacts/release-v0.1-a1/performance-3.json) 保存逐次值。使用与产品相同的 Release core，加测试专用分配计数器；GetProcessMemoryInfo.PeakPagefileUsage 记录自身进程 private commit 峰值，门槛134,217,728 bytes；所有轮次低于门槛。每轮3次前置测量后，在同一进程连续100次，释放报告后的C++存活分配始终0，句柄始终94。

首次指新进程首次分析；**未清除 Windows 文件缓存，不能称为物理磁盘冷缓存测量**。数据只说明此受控本地环境，不是跨设备吞吐保证。

测量修正记录：acceptance-final3 的三轮因自定义“末次 private bytes 不得高于前十次最大值”检查失败。该实现把进程堆缓存/提交量当成业务持有内存，不能直接判断泄漏。保留原始失败与全部数值；随后增加 C++ new/delete 存活计数，直接检验批准要求中的未释放业务内存，同时保留逐次 private bytes、原128 MiB门槛及100次句柄检查。最终精确存活计数为0；未提高任何已批准上限或减少测试次数。未声称证明所有系统库永不泄漏。

## 6. 已知问题与最小解决方案

1. **已按用户批准处理 TEST-FILE-009。** 映射盘不是产品依赖；用户要求非必需就不准备该环境，现将缺少现成映射盘的实机场景记为 NOT_APPLICABLE。设备/ADS/UNC/重解析拒绝继续 PASS；新增自有本地 Offline 属性夹具实际验证返回3、REPARSE_OR_PLACEHOLDER、hash=null，并恢复属性。产品拒绝网络/不可用文件的代码不变。未测试真实云提供商的端到端行为，不作该兼容承诺；此前将云服务实机环境也要求为必需过于严格，现依照原有受控夹具策略验证拒绝分支。[原阻塞报告](COMPLETION_REPORT_PRE_A1.md) 和旧日志原样保留。
2. VS 附带 CMake 完整配置崩溃未定位根因；本交付构建固定已验证的官方4.4.3。此替代工具消除了当前构建阻塞，旧版仍不建议用于复现。
3. 默认命令沙箱存在 CryptUnprotectData 2148073483 环境故障，本次用已审批执行通道完成，实际产品测试令牌仍未提升；没有更改系统安全设置。
4. 静态方法的固有限制：固定文件名不能认证配套身份；目录元数据不是安装包快照；版本 API 可能含 MUI；导入不证明运行调用；无匹配不能排除动态行为。报告已保留对应限制，不自动动态补救。
5. 未进行第三方真实应用广泛兼容性实验；无准确率宣称。当前交付为本机可审查构建，不是签名发行包或安装器。

## 7. 刻意延期与停止

未安装或集成 Frida、Microsoft Detours、ETW tracing、DLL injector、runtime tracer、Environment Adapter 或 DiE。没有目标启动、调试、附加、目标进程/模块枚举、目标内存读取、挂钩、注入、时区/注册表/环境/安全设置修改。延迟导入条目、依赖遍历、ASAR/JAR解析、运行观察、Adapter、GUI、服务和自动升级均未实现。

下一阶段建议：**READY FOR V0.2 REVIEW**。原因是用户批准的 R2+A1 范围内全部85个必测ID通过。映射盘环境排除有本次用户指令与变更记录，不是私自豁免；其余安全、资源预算与性能门槛没有降低。此结论只供人工审查；V0.2 仍需用户明确授权，本次没有进入。

**STOP：完成报告已提交，当前停止在 V0.1。**