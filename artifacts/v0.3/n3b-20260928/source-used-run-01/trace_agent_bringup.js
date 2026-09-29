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
                    const caller = Process.findModuleByAddress(this.returnAddress);
                    if (caller !== null && caller.name.toLowerCase() === 'frida-agent.dll') {
                        ++suppressed;
                        return;
                    }
                    if (sent >= 32) { ++dropped; return; } // Minimal fixture budget, not full-profile throughput.
                    seq = seq.add(1);
                    ++sent;
                    send({kind: 'entry', observedAt: new Date().toISOString(), sequence: seq.toString(),
                        pid: Process.id, tid,
                        callerAddress: hex(this.returnAddress),
                        callerModule: caller === null ? null : caller.name.toLowerCase(),
                        callerModulePath: caller === null ? null : caller.path,
                        callerRva: caller === null ? null : hex(this.returnAddress.sub(caller.base)),
                        callerGeneration: caller === null ? null : 0,
                        callerStatus: caller === null ? 'unknown' : 'matched',
                        callerReason: caller === null ? 'ADDRESS_NOT_IN_MODULE_SNAPSHOT' : null});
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
