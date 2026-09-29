# N3B incremental pre-attach source audit — 2026-09-29

Baseline: N3A checkpoint fbf79079ebe9d99523989d0b3cfceefa85893aff. N3A's full 179-record/2,204-file validation and license collection are reused, not rerun. This audit concerns the new worker engine, embedded fixed agent, and controlled-fixture host. Exact audited files and current build identities are in incremental-gate.json. No real attach was used to establish this pre-attach gate; behavioral tests remain separate.

## Newly reachable backend path

The private dispatcher accepts only describe, ACK, prepare/record/lease phases of start, and stop. Prepare carries one verified Observer identity, not a script, DLL, endpoint or arbitrary API. It emits attachAttemptStarted without initializing Frida. Only the ACK, sent after the host rechecks the retained original identity handle and accepts the normalized notice, reaches BringupEngine::attach. The worker uses FRIDA_DEVICE_TYPE_LOCAL, default nonpersistent session options, and the one fixed GetLocalTime script compiled into its binary. No external script file is opened at runtime.

The new calls enter frida.vala Device.attach -> local WindowsHostSession -> WindowsHelperProcess.inject_library_file. The N3A constrained normal/inprocess helper branch is reused without source/configuration change; it has no elevated catch/retry. The audited devkit static library embeds the same helper/agent closure. Existing N3A source records explain normal helper selection, rejected service/elevated entry, no debug privilege acquisition and current-user private pipe creation. No new patch to helper/core is made. Equality checks cover the reused devkit and actual helper/agent binaries, not a new claim that all N3A tests were rerun.

Only create_script/load/post/unload/detach/manager-close are added. The source does not call enable_debugger, remote-device selection, spawn/child gating, device kill, JIT/compiler backend, symbol lookup or arbitrary NativeFunction selection. In frida.vala, InspectorServer construction/start occurs in the distinct enable_debugger method; the new engine never calls it. Retaining the Gum inspector link dependency still does not expose that endpoint.

## Fixed agent and dynamic resolution boundary

NativeFunction resolves only GetCurrentProcess, GetProcessTimes and QueryFullProcessImageNameW from the already loaded kernel32 module, querying the agent's own process. Win32 BOOL uses int32 and x86 uses stdcall explicitly; x64 uses win64. Exact FILETIME uses UInt64. The worker checks PID, decimal ticks, case-insensitive full path, architecture and session nonce before allowing resolution; an error unloads and detaches without installing a listener.

After host registration acceptance and start barrier, the fixed listener is installed only on GetLocalTime. It records entry and immediate return-address module. Process.findModuleByAddress -> Gum quick process -> gum_process_find_module_by_address (gumprocess-windows.c) uses GetModuleHandleExW FROM_ADDRESS/UNCHANGED_REFCOUNT and native module metadata. It does not invoke DebugSymbol, Backtracer, dbghelp or symsrv. No symbol-server/network request is reachable through this script. Generic socket/DNS imports in linked GLib/core are not classified as observed network behavior.

The callback never reads or changes business arguments/return value, preserves lastError, suppresses recursive/known agent calls, bounds emitted entries to 32 for this internal fixture-only bring-up and catches collection errors. These bounds are not final full-profile throughput acceptance. A 500ms control heartbeat and 2s agent-local expiry detach listeners if the host/worker lease stops. Script unload and session detach follow a requested stop. Runtime survival/LastError behavior is NOT proven by source inspection and is not marked PASS here.

## Host identity, transport and cleanup

The internal host links the unchanged N2 Observer/SessionModel. observeWithLeases yields the original shared limited-query handle. The same shared_ptr/handle is held and rechecked before the attach ACK, after self-handshake and after detach. It never reopens by PID as a replacement identity. Ready is transformed to Analyzer-owned BindingRegistration and accepted before its bindingId is ACKed. Coverage and events go through the existing normalized validators; host receivedAt is assigned on acceptance. Private frames are evidence only, not revision4 public report objects.

The worker alone is created suspended, assigned to a new kill-on-close Job and resumed. Explicit inherited handle list contains only two anonymous-pipe ends. Target is already independently launched by the fixture test driver, is never suspended, never assigned to the worker Job and is never killed. The only TerminateProcess branch uses the exact newly created worker handle if Job assignment fails. Test watchdog kills only its own host (closing the worker Job); target receives normal q/EOF and its actual exit is recorded. Real helper Job inheritance/cleanup and target survival remain behavioral checks, not inferred PASS.

Wire frames retain nonce/session/version and strictly consecutive sequence, duplicate-key rejection and <=1MiB bounds. At most one outgoing unacknowledged frame; callbacks only enqueue bounded messages. There is no reliable retry protocol. Malformed/unauthenticated frames cannot enable an alternate backend/inspector. Seven no-target tests on the current worker are required by the incremental gate.

## Binary corroboration and limits

New worker/host PE headers, imports and dependent DLL lists are saved. Both are x64; new worker statically links the policy devkit and uses only listed Windows DLLs. The host uses the same MSVC DLL runtime class as N2. Forbidden privilege/target-security remediation imports are absent; this corroborates, and does not replace, the above reachable-path analysis. Service-related code retained inside the unchanged embedded helper remains covered by the N3A rejected-entry analysis.

Pre-attach conclusion applies only when incremental-gate.json validates exact current source/build inputs, seven no-target results, binaries and this audit. PB-003/004/005/007/008, denial, target survival and N3B completion remain NOT_RUN until actual controlled runs. No full profile, commercial app or threshold acceptance is authorized by this file.

Incremental revision 03: host-worker heartbeat uses only the approved start opcode with phase=lease; no added wire opcode. Backend errors are converted to the existing TraceFailure codes/stages and accepted by SessionModel before ACK. First-run source inputs and original gate/binaries remain preserved; this gate applies only to the rebuilt components.
