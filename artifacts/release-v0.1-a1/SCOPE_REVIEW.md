# V0.1 产品范围审查

审查对象：本次最终构建的 src/、CMakeLists.txt、dependencies.lock.json，以及 product-imports.txt / product-dependencies.txt；源文件 hash 见 source-manifest.csv。审查日期 2026-09-26。

结论：TEST-SCOPE-002/003/005 PASS。结论来自源码调用路径审查、最终 PE 导入检查和自有 canary/导出保护测试的组合；没有采用 ETW、注入、API hooking 或其他 V0.2 动态追踪。

- main.cpp 只做参数、分析调用、报告提交与控制台/UTF-8 输出。没有启动器或后台服务。
- core.cpp 对目标使用只读文件句柄、稳定身份复核、CNG SHA256。GetDriveTypeW 在目标打开前拒绝远端类型；各路径组件用 OPEN_REPARSE_POINT 检查。没有枚举目标进程、进程内存或加载模块。
- pe.cpp/collect.cpp 读取有界文件字节和允许的 Windows 版本资源 API；普通导入为静态事实。没有调用目标入口或导出，没有动态加载目标 DLL，也没有为序号解析而加载系统 DLL。版本 API 的 MUI 来源限制已在报告保留。
- directory.cpp 只尝试 38 个固定路径和父组件的元数据；无目录枚举、无递归。没有打开目录内脚本、规则、ASAR/JAR 内容。
- rules.cpp 使用内置 R2 规则，分数不代表概率；没有外部规则系统、插件或 V0.2 占位产品模块。
- output.cpp 写入位置只能来自显式 --output，创建新临时文件后不覆盖提交。输入/固定签名/已有文件/危险路径均拒绝。删除只用于本次创建的临时报告清理。
- 最终 EXE 直接依赖为 bcrypt、VERSION、KERNEL32、MSVC/UCRT。完整导入表没有进程启动、调试、注入、目标加载、网络请求或时区/ACL 修改入口。CRT 的常规系统行为不等于目标分析后端。
- 没有 Frida、Detours、ETW tracing、injector、tracer DLL、Environment Adapter、DiE 或额外运行时依赖。
- 产品不主动联网、上传、遥测；开发工具及锁定头文件的下载属于构建准备。报告保留本地路径，默认仅本地输出。

测试框架边界：cli.ps1 仅在明确自检步骤执行项目自有 canary，验证标记后删除标记，再调用 Analyzer 并确认标记没有出现。ACL 与 junction 只作用于测试自有目录，ACL 在 finally 恢复。performance.cpp 查询的是自身进程内存与句柄。allocation_counter.cpp 仅链接性能测试 EXE；三种 ANALYZER_TESTING 故障控制仅链接 analyzer_test_core，产品 analyzer_core 没有这些控制。产品调用路径不执行这些测试行为。

标准用户证据：cli/standard-user-token.txt 显示 Medium Integrity（S-1-16-8192），Administrators deny-only；TEST-SCOPE-004 在此令牌实际运行成功。本次是管理员账户的未提升标准权限令牌，不声称另建了非管理员账户。没有为产品提权或修改用户目标 ACL。

静态审查和受控 canary 不证明任意第三方应用与故障磁盘都绝对无副作用；本次没有修改系统安全设置来获得结果。
R2+A1复核：产品源码hash与前次人工审查逐文件相同；本次已重跑canary/权限/导出测试并检查新二进制依赖。映射盘环境前置要求由用户排除，网络拒绝逻辑不变。
