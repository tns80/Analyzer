# N5 requirement/backend conflict review

**N5 BLOCKED。** 需要用户审查一个明确冲突，未修改 V03-S1.2。

**要求：** 在 UCRT 初始未加载的自有 fixture 中，进入 fixed JS/profile ready 时仍应记录 unavailable/module_not_loaded、零 coverage window；随后真实 LoadLibrary 才产生动态 registration/ACK/window，并能真实 unload/reload。

**当前 backend 事实：** Windows agent 在 JS 前必须建立 GDBus 通信。固定 GIO 的 g_dbus_connection_new → _g_dbus_initialize → ensure_required_types → GSocket prelude → g_networking_init → WSAStartup 路径，在实际 x64/x86 SDK objects 中均保留。当前两种系统 WS2_32.dll 的 normal imports 依赖 CRT contracts/UCRT。因此它们必须在 JS 前把 UCRT 加入目标。已有独立 fixture 的初始 absent 与 agent 第一条诊断的 present 相互吻合。

**为什么单纯 delay-load 无效：** 它只把 WS2_32 的载入从 PE import 初始化推迟到首次 WSAStartup；首次调用仍然发生在 pre-JS startup。即使其余 CRT-bearing imports 全部安全推迟，也无法满足所需的 absent 条件。未采用候选，未改 native assets，未执行 attach。

**最小需要明确的审查方向：** 是否另行批准改变 pinned dependency/backend 的初始化路线，以移除这个必需的 pre-JS Winsock 初始化；或对该 backend 与本机的 initially-missing requirement 冲突作正式规格决定。前者必须保留可解释的初始化安全语义、source/toolchain/license provenance 和 policy/binary gate；不能仅删除一个初始化调用。后者必须明确修订已批准要求，不能把旧 FAIL/NOT_RUN 自动改为 PASS。**本次不选择、不实施任一方向。**

normalized contract 没有表达问题，不需要更换 registration/generation 模型。强制 unload、假 missing、换模块、弱化 lifecycle acceptance、扩大权限或降低 frozen threshold 均不是解决方案。

完整审查：[feasibility-review.md](feasibility-review.md)。关键证明：[actual link inputs](actual-link-inputs.json)、[compiled startup chain](compiled-startup-chain.json)、[precise PE graph](precise-import-graph.json)、[ordinal proof](winsock-ordinal-proof.json)、[rejected candidate](candidate-link-review.json)。这些是静态/source/build-input evidence，未冒充新的 REAL_OS 验收。

原 HEAD/remote `ec0f5c6`；dirty N5 保留；无 commit/push。N2–N4/PB/threshold freeze 历史 PASS 不改；N6 NOT_STARTED。**STOP，待 conflict review 决定后才确定下一步。**
