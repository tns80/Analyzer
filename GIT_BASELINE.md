# Git baseline — V0.2 completed / V03-S1.1 checkpoint

日期：2026-09-28。仅执行用户批准的首次 Git/GitHub 归档，未修改规格、源码、测试或历史证据；没有执行 S1.2、Frida、PB/TR 或产品构建。

## 当前状态与历史说明

本 checkpoint 的含义是 V0.2 已完成 + V0.3 S1.1 specification checkpoint，位于 S1.2 最终修订之前。旧 README、AGENTS、Completion Report 中“master 无 HEAD / 未授权 commit/push”的描述保留为当时事实；本次用户明确授权首次归档覆盖其归档权限限制，不授予产品实施许可。五份 V0.3 规格内容原样保留。
恢复审计时本地 master 无 HEAD、无远端、索引为空。GitHub 实际发现 tns80/Analyzer 已是 private 空仓库，git ls-remote 无引用；因此使用同名空库，不创建重复库、不生成远端 README/模板。不要把“已存在”说成本轮新建。
目标仓库：https://github.com/tns80/Analyzer 。首次提交消息：
`Establish V0.2 baseline and V0.3 S1.1 specification checkpoint`。
提交身份使用已认证 GitHub 用户 tns80 及其 noreply 地址，仅配置本仓库；不写入访问凭证。

## 归档选择

- 提交 src/、tests/（含 fixture source）、tools/ 下项目脚本、CMakeLists.txt、所有根目录原文档、锁文件、third_party/ 固定依赖及许可证、samples/v0.1-baseline/。
- 保留 artifacts/ 历史阶段日志、失败记录、矩阵、manifest、JSON、审计反汇编和 N0 源码快照；不将较早失败改成 PASS。release2 为正式证据，manual-validation 六份 JSON 为额外人工复验，两者保持独立。
- 提交 dist/ 的全部13个现有文件（V0.1/V0.2 ZIP、解包EXE、说明、许可证、hash与样本），合计约1.63MiB。解包目录虽与ZIP部分重复，但被完成报告直接引用且体积小，作为正式交付参考一并保存，不重建。
- 特例提交 build/v0.2-n0-static/analyzer/Release/analyzer.exe。原自动测试硬编码依赖它；SHA256=a3d9ddd242f677a697be45e85cbc8d865d708f8fd031c0b76b91c2ae23ac13d3。这是已审计的静态对照，不是当前产品，不能覆盖 src/ 或 dist/。其他 build 生成物排除。
- .gitignore 精确排除工具链解包/下载缓存、构建中间文件、IDE缓存、带32位GUID的临时 cli/fs/fixtures 工作目录。联接、ACL/ADS和长路径测试现场仍在本机；Git不保存这些Windows文件系统状态。fixture source、旁边的实际结果/日志/manifest仍提交。
- 排除 artifacts/m6/performance-100MiB.exe（100MiB可生成输入）、artifacts/v0.2/release2/invalid/oversize-input.json（33MiB空填充输入）；保留生成脚本 tests/runtime_invalid.ps1、BuildAndTest/性能fixture逻辑、实际结果和清单。上述输入未删除或修改。
- 不使用泛化的 *.json、*.log、*.exe 或整个 artifacts/dist 忽略规则。旧日志作为历史证据保留，未来显式 artifacts/tmp/、artifacts/scratch/ 才忽略。
- .gitattributes 使用 * -text 禁用Git换行转换，保证证据、锁定依赖和规格与本机字节一致。此项不改任何现有内容；新克隆无需依靠全局autocrlf设置维持hash。

## 敏感信息与隐私审计

提交前候选扫描覆盖1,234个文件（约63.65MiB）及发行ZIP内部11个成员，包括待提交EXE的UTF-8/UTF-16字符串视图。检查password/token/API key/private key/cookie/authorization、已知GitHub/云端token格式、JWT、凭证URL及凭证文件名；没有发现真实credential。70条关键词命中经分类为Windows token/完整性等级测试、JSON lexer术语、授权说明。自动规则扫描不构成对所有未知编码秘密的数学保证。
Git认证仅通过已有凭证管理器在内存使用；没有将凭证写入仓库、日志或归档说明。没有Frida临时凭证或产品依赖。

报告包含隐私相关元数据，选择保留原始证据到用户授权的private仓库，不进行脱敏改写：
- artifacts/v0.2/release2/ 的构建/运行/权限日志、manifest、filesystem/cli/runtime输出及真实应用样本包含本地用户名/绝对路径、PID、创建时间、模块地址/路径。
- artifacts/v0.2/manual-validation/ 的基线合并、static和wrong-baseline报告等含本地用户路径；所有六份报告含目标路径/进程相关元数据，角色/命令行不能从文件名推断。
- artifacts/release-v0.1-a1/、artifacts/acceptance-final*/、artifacts/m0..m6/、artifacts/v0.2/n0/final/release/dev-*/ 等历史记录亦含构建路径、部分机器/权限信息；standard-user-token.txt是权限组/完整性等级信息，不是登录token。
- samples/v0.1-baseline/、dist/内样本包含应用安装路径；根文档含项目绝对路径。部分EXE含编译期路径。普通路径不是credential，但分享仓库会披露这些本地信息。
归档路径分类逐文件清单见 GIT_BASELINE_PRIVACY_PATHS.txt（只列文件名，不复制报告内容）。

## 恢复与停止

此checkpoint保存已选择的源码/交付证据，不承诺Git能恢复Windows ACL、联接、ADS、工具安装、运行中应用或被忽略的临时工作区。在新机器按现有锁/构建脚本恢复工具，用新目录生成fixture，不覆盖release2或manual-validation。N0对照已显式归档。
本轮只做文件/敏感信息/Git验证，不重跑V0.1/V0.2历史验收，不运行任何V0.3产品测试。push后须核验private、master跟踪origin/master、local/remote SHA相同及工作区干净。完成即STOP；S1.2另等用户指令。
