// Internal N3B/N4 build only. Embedded at compile time; never a user script.
// config is supplied by the fixed worker from the retained Observer identity.
'use strict';
const kernel = Process.getModuleByName('kernel32.dll');
const systemAbi = Process.pointerSize === 8 ? 'win64' : 'stdcall';
const currentProcess = new NativeFunction(kernel.getExportByName('GetCurrentProcess'), 'pointer', [], systemAbi);
const processTimes = new NativeFunction(kernel.getExportByName('GetProcessTimes'), 'int',
    ['pointer', 'pointer', 'pointer', 'pointer', 'pointer'], systemAbi);
const imageName = new NativeFunction(kernel.getExportByName('QueryFullProcessImageNameW'), 'int',
    ['pointer', 'uint', 'pointer', 'pointer'], systemAbi);
const times = Memory.alloc(32);
const name = Memory.alloc(32768 * 2);
const length = Memory.alloc(4);
length.writeU32(32768);
if (!processTimes(currentProcess(), times, times.add(8), times.add(16), times.add(24)) ||
    !imageName(currentProcess(), 0, name, length)) {
    throw new Error('IDENTITY_UNVERIFIED');
}
// Exact FILETIME arithmetic through UInt64, never a lossy JS Number.
const ticks = uint64(times.add(4).readU32()).shl(32).or(times.readU32()).toString();
const identity = {pid: Process.id, creationTimeTicks: ticks,
    path: name.readUtf16String(length.readU32()), architecture: Process.pointerSize === 8 ? 'x64' : 'x86',
    nonce: config.nonce};
send({kind: 'identity', identity});

let listener = null;
let active = false;
let seq = uint64(0);
let sent = 0;
let dropped = 0;
let suppressed = 0;
let lastLease = Date.now();
const busy = new Set();
const hex = value => '0x' + value.toString().replace(/^0x/, '').padStart(16, '0');
let binding = null;
// The pinned module observer enumerates initial modules under the registry lock,
// then serializes add/remove callbacks through the same JS scope as onEnter.
const modules = new Map();
const generations = new Map();
let moduleMapReliable = true;
const moduleObserver = Process.attachModuleObserver({
    onAdded(module) {
        try {
            const key = module.path.toLowerCase();
            if (modules.size >= 4096 || (!generations.has(key) && generations.size >= 4096)) {
                moduleMapReliable = false;return;
            }
            const generation = generations.has(key) ? generations.get(key) + 1 : 0;
            generations.set(key, generation);
            modules.set(hex(module.base), {base: module.base, size: module.size,
                name: module.name.toLowerCase(), path: module.path, generation});
        } catch (_) { moduleMapReliable = false; }
    },
    onRemoved(module) {
        try { modules.delete(hex(module.base)); }
        catch (_) { moduleMapReliable = false; }
    }
});
function callerAt(address) {
    const result = {callerAddress: hex(address), callerModule: null, callerModulePath: null,
        callerRva: null, callerGeneration: null, callerStatus: 'unknown',
        callerReason: 'ADDRESS_NOT_IN_MODULE_SNAPSHOT'};
    try {
        if (!moduleMapReliable) { result.callerReason = 'MODULE_SNAPSHOT_UNRELIABLE';return result; }
        for (const module of modules.values()) {
            if (address.compare(module.base) < 0 || address.compare(module.base.add(module.size)) >= 0) continue;
            if (!module.path || unescape(encodeURIComponent(module.path)).length > 8192) {
                result.callerReason = 'PATH_NOT_RELIABLE';return result;
            }
            return {...result, callerModule: module.name, callerModulePath: module.path,
                callerRva: hex(address.sub(module.base)), callerGeneration: module.generation,
                callerStatus: 'matched', callerReason: null};
        }
    } catch (_) { result.callerStatus = 'failed';result.callerReason = 'MODULE_QUERY_FAILED'; }
    return result;
}

function stop(reason) {
    active = false;
    if (listener !== null) {
        listener.detach();
        listener = null;
        Interceptor.flush();
    }
    send({kind: 'closed', observedAt: new Date().toISOString(), lastSequence: seq.toString(),
        droppedKnown: dropped, internalSuppressed: suppressed, reason});
}

function control(message) {
    if (message.type === 'lease') {
        lastLease = Date.now();
    } else if (message.type === 'resolve') {
        // Reached only after worker compared self-handshake with Observer values.
        if (binding !== null || listener !== null) throw new Error('PROTOCOL_ERROR');
        const address = kernel.getExportByName('GetLocalTime');
        const implementation = Process.findModuleByAddress(address);
        if (implementation === null) throw new Error('API_UNAVAILABLE');
        binding = {api: 'GetLocalTime', apiCandidates: ['GetLocalTime'], apiModule: 'kernel32.dll',
            exportModule: kernel.name.toLowerCase(), exportModulePath: kernel.path,
            implementationModule: implementation.name.toLowerCase(), implementationModulePath: implementation.path,
            address: hex(address), generation: 0,
            resolution: implementation.base.equals(kernel.base) ? 'export_address' : 'resolved_address_chain_unknown',
            forwarderChain: []};
        send({kind: 'binding', binding});
    } else if (message.type === 'record') {
        // Host registration ACK and start barrier precede this control message.
        if (binding === null || listener !== null) throw new Error('PROTOCOL_ERROR');
        const address = ptr(binding.address);
        listener = Interceptor.attach(address, {
            onEnter() {
                if (!active) return;
                const savedError = this.lastError;
                const tid = this.threadId;
                if (busy.has(tid)) { ++suppressed; return; }
                busy.add(tid);
                try {
                    const caller = callerAt(this.returnAddress);
                    if (caller.callerModule === 'frida-agent.dll') {
                        ++suppressed;
                        return;
                    }
                    seq = seq.add(1);
                    if (sent >= 256) { ++dropped; return; } // Bounded N4 fixture matrix, not full-profile throughput.
                    ++sent;
                    send({kind: 'entry', observedAt: new Date().toISOString(), sequence: seq.toString(),
                        pid: Process.id, tid, ...caller});
                } catch (error) {
                    ++dropped; // Fail open: never throw through the target callback.
                } finally {
                    busy.delete(tid);
                    this.lastError = savedError;
                }
            }
        });
        Interceptor.flush();
        active = true;
        lastLease = Date.now();
        send({kind: 'recording', observedAt: new Date().toISOString()});
    } else if (message.type === 'stop') {
        stop('requested');
        return;
    } else {
        throw new Error('PROTOCOL_ERROR');
    }
    recv(control);
}
recv(control);
setInterval(() => {
    if (active && Date.now() - lastLease >= 2000) stop('lease_expired');
}, 500);
