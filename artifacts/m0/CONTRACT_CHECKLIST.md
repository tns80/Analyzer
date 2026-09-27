# M0 报告契约设计检查清单
基线：REPORT_CONTRACT R2；schemaVersion=1，schemaRevision=2，analyzerVersion=0.1.0，rulesetVersion=0.1-r2。
这是设计预期，不是 Analyzer 实际输出或验收通过记录。

| 必需字段/结构 | 设计与检查方法 |
|---|---|
| schemaVersion/schemaRevision/analyzerVersion/rulesetVersion | 固定类型和真实构建版本；TEST-REPORT-002 |
| application.requestedPath/path/name | Unicode 原始请求/实际规范路径/文件名；失败未知为 null，requestedPath 保留 |
| application.sha256/fileSize/lastWriteTime | 同一稳定读取对象的全文件 SHA256、整数大小、UTC 时间；独立 hash 对照 |
| application.fileVersion/productName/companyName | 可空字符串；确定资源语言；不以文件名补值 |
| application.architecture/runtimeArchitecture | PE Machine 映射/恒 unknown；包括 AnyCPU |
| application.identityStatus | checked/changed/unavailable；前后身份检查 |
| application.metadataProvenance/metadataLanguage | 查询成功 windows_version_api/实际语言代码页，否则 null |
| capabilities | staticAnalysis=true，其余 runtimeAnalysis/apiTrace/registryTrace=false |
| analysis.mode/status/startedAt/durationMs | static；complete/partial/failed；UTC；非负整数 |
| analysis.stageStatus | fileIdentity/peHeaders/imports/versionMetadata/directorySignatures 各自真实状态 |
| framework.type/confidence/confidenceLevel/scoreMeaning | 规则阈值；unknown 分数 0；heuristic_not_probability |
| framework.components/evidenceIds/candidates | 父族去重、mixed 最小值；弱候选保留；引用完整 |
| candidate.type/confidence/confidenceLevel/evidenceIds/scoreBreakdown | 全部非零候选；每条规则 ruleId/group/rawPoints/effectivePoints/evidenceIds |
| processModel | {type:unknown} |
| timezoneSources | win32Api/registry/icu/java/node 只允许 unknown/possible |
| timezoneSourceEvidence | 对应五数组；possible 非空，registry 恒空 |
| recommendedAdapters | 恒 [] |
| evidence | id/source/category/key/value/confidence/detail/method/artifact/locator；只有直接静态事实 |
| evidence.id | s:SHA256(规范 JSON [主hash,method,artifact,locator,value])；无根路径/时间/分数/浮点 |
| staticAnalysis.pe | machine/format/characteristics/isDll/clrHeaderStatus；取得时保留 clrFlags |
| staticAnalysis.imports.normal | status/modules；dll/originalDll/symbols；name 与 ordinal 恰一非 null；排序去重 |
| staticAnalysis.imports.delay | status=not_supported；directoryPresent 布尔或 null |
| staticAnalysis.directory | root/strategy/status/plannedProbeCount/attemptedProbeCount/probes |
| probe | relativePath/state/fileSize/lastWriteTime/reasonCode；不把 error 当 absent |
| diagnostics | code/severity/stage/message/nativeError；nativeError 不猜 |
| limitations | 八条固定代码全部保留 |
| failed 封套 | 保留可靠事实；重置推断及其引用；未完成完整 hash 不创建 evidence ID |
| JSON/文本 | UTF-8 无 BOM、合法转义、控制字符安全；同一对象驱动 |
| 导出 | 致命失败不提交；独占临时写入及不覆盖提交；组合导出失败无成功 stdout |

## 三类示例预期
1. complete：自有 x64 无版本/无普通导入 PE，稳定身份；fileIdentity/peHeaders/imports/directorySignatures=complete，versionMetadata=not_applicable；framework=unknown、timezone 全 unknown。
2. partial：相同主文件但固定 resources 分支为重解析点；probe=skipped、有原因，directorySignatures=partial；其他已知事实保留；退出 0。
3. failed：不存在的本地 EXE；退出 3、身份不可用；无 hash/无 evidence；下游 not_run，所有推断 unknown；--json 返回封套，--output 不提交。

这些场景须由实现后实际执行替换为交付样本；此处不编造 hash、PID、API 事件或实际报告。
