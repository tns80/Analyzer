// Fixed tz-core-1 policy agent. Embedded at compile time; never a user script.
// config is supplied by the fixed worker from the retained Observer identity.
'use strict';
const bootstrapModules=Process.enumerateModules().map(m=>m.name.toLowerCase());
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
send({kind:'bootstrapFacts',beforeIdentity:{ucrt:bootstrapModules.includes('ucrtbase.dll'),dbghelp:bootstrapModules.includes('dbghelp.dll')},
    afterIdentity:{ucrt:Process.findModuleByName('ucrtbase.dll')!==null,dbghelp:Process.findModuleByName('dbghelp.dll')!==null}});

let active = false;
let seq = uint64(0);
let sent = 0;
let dropped = 0;
let suppressed = 0;
let lastLease = Date.now();
const busy = new Set();
const hex = value => '0x' + value.toString().replace(/^0x/, '').padStart(16, '0');
let readyResolved = false;
let tokenSequence = 0;
const bindingStates = new Map();
const bindingGenerations = new Map();
function logicalKey(b) { return JSON.stringify([b.api, b.apiCandidates, b.apiModule]); }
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
                name: module.name.toLowerCase(), path: module.path, generation, source: module});
            if (readyResolved && active) considerBindings();
        } catch (error) {
            moduleMapReliable=false;
            if(readyResolved && active)send({kind:'moduleFailure',detail:String(error).slice(0,1024)});
        }
    },
    onRemoved(module) {
        try {
            if (readyResolved) closeModuleBindings(module);
            modules.delete(hex(module.base));
        }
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

// Read only bounded PE export metadata in this selected process. No instruction scan.
function exportForwarder(module, symbol) {
    try {
        const base=module.base, size=module.size;
        const checked=(rva,n)=>{ if(rva<0 || n<0 || rva>size-n) throw new Error('PE bounds');return base.add(rva); };
        if(checked(0,64).readU16()!==0x5a4d)return undefined;
        const pe=checked(60,4).readU32();if(checked(pe,24).readU32()!==0x4550)return undefined;
        const optional=pe+24, magic=checked(optional,2).readU16();
        if(magic!==0x10b && magic!==0x20b)return undefined;
        const directory=optional+(magic===0x20b?112:96);
        const rva=checked(directory,8).readU32(), bytes=checked(directory+4,4).readU32();
        if(!rva || bytes<40)return null;checked(rva,bytes);
        const exports=checked(rva,40), ordinalBase=exports.add(16).readU32();
        const functions=exports.add(20).readU32(), names=exports.add(24).readU32();
        if(functions>65536 || names>65536)return undefined;
        const functionRva=exports.add(28).readU32(), nameRva=exports.add(32).readU32(), ordinalRva=exports.add(36).readU32();
        const readString=(at,limit)=>{let value='';for(let n=0;n<limit;n++){const c=checked(at+n,1).readU8();if(c===0)return value;value+=String.fromCharCode(c);}throw new Error('PE string bound');};
        let ordinal=-1;
        if(symbol.startsWith('#')) ordinal=Number(symbol.slice(1))-ordinalBase;
        else for(let n=0;n<names;n++) {
            const name=checked(nameRva+n*4,4).readU32();
            if(readString(name,512)===symbol){ordinal=checked(ordinalRva+n*2,2).readU16();break;}
        }
        if(!Number.isInteger(ordinal)||ordinal<0||ordinal>=functions)return undefined;
        const target=checked(functionRva+ordinal*4,4).readU32();checked(target,1);
        return target>=rva && target<rva+bytes ? readString(target,Math.min(512,rva+bytes-target)) : null;
    } catch (_) { return undefined; }
}
const moduleHandle = new NativeFunction(kernel.getExportByName('GetModuleHandleW'),'pointer',['pointer'],systemAbi);
const resolverEnvironment={
    module(name) {
        // The observer's new module is authoritative during onAdded; a cached
        // Process lookup need not yet include it while that callback is running.
        for(const module of modules.values())if(module.name===name)return module.source;
        const loaded=Process.findModuleByName(name);if(loaded)return loaded;
        // Ask the actual loader only for an already-loaded handle; never LoadLibrary.
        if(!name.startsWith('api-ms-') && !name.startsWith('ext-ms-'))return null;
        const handle=moduleHandle(Memory.allocUtf16String(name));return handle.isNull()?null:Process.findModuleByAddress(handle);
    },
    exportAddress(module,symbol) { return module.findExportByName(symbol); },
    implementation(address) {
        for(const module of modules.values())if(address.compare(module.base)>=0 && address.compare(module.base.add(module.size))<0)return module.source;
        return Process.findModuleByAddress(address);
    },
    forwarder:exportForwarder,hex
};
function describeBinding(b) {
    const key=logicalKey(b), generation=bindingGenerations.has(key)?bindingGenerations.get(key)+1:0;
    bindingGenerations.set(key,generation);b.generation=generation;
    const state={token:'registration:'+ ++tokenSequence,binding:b,key,bindingId:null,listener:null,
        from:null,first:null,last:null,terminal:b.resolution==='unresolved',late:active};
    bindingStates.set(state.token,state);return state;
}
function considerBindings() {
    for(const b of resolveTimezoneProfile(resolverEnvironment)) {
        if(b.resolution==='unresolved')continue;
        const key=logicalKey(b);
        if(Array.from(bindingStates.values()).some(s=>s.key===key && !s.terminal))continue;
        if(bindingStates.size>=64)throw new Error('TRACE_BUDGET_EXCEEDED');
        const state=describeBinding(b);
        send({kind:'bindingRegistered',token:state.token,binding:b});
    }
}
function windowNotice(state,closed) {
    return {token:state.token,bindingId:state.bindingId,generation:state.binding.generation,
        activeFrom:state.from,activeUntil:closed?new Date().toISOString():null,
        sequenceFirst:closed?state.first:null,sequenceLast:closed?state.last:null,complete:closed,
        status:state.late?'partial':'active_window'};
}
function closeBinding(state) {
    if(state.terminal)return null;
    state.terminal=true;
    if(state.listener!==null){state.listener.detach();state.listener=null;}
    return state.from===null?null:windowNotice(state,true);
}
function closeModuleBindings(module) {
    for(const state of bindingStates.values()) {
        const path=state.binding.implementationModulePath;
        if(path===null || path.toLowerCase()!==module.path.toLowerCase())continue;
        const window=closeBinding(state);
        if(window)send({kind:'coverage',window});
        else if(!state.bindingId)send({kind:'bindingExpired',token:state.token});
    }
}
function install(state) {
    if(state.terminal)return;
    if(!state.bindingId || state.listener!==null)throw new Error('PROTOCOL_ERROR');
    const address=ptr(state.binding.address);
    const module=resolverEnvironment.implementation(address);
    if(!module || module.path.toLowerCase()!==state.binding.implementationModulePath.toLowerCase())throw new Error('HOOK_INSTALL_FAILED');
    state.listener=Interceptor.attach(address,{
        onEnter(args) {
            if(!active || state.terminal)return;
            const savedError=this.lastError,tid=this.threadId;
            if(busy.has(tid)){++suppressed;return;}
            busy.add(tid);
            try {
                const caller=callerAt(this.returnAddress);
                if(caller.callerModule==='frida-agent.dll'){++suppressed;return;}
                seq=seq.add(1);
                if(sent>=20000){++dropped;return;}
                const sequence=seq.toString();
                const entry={kind:'entry',bindingId:state.bindingId,observedAt:new Date().toISOString(),sequence,
                    pid:Process.id,tid,timezoneContext:timezoneContext(state.binding,args),...caller};
                if(JSON.stringify(entry).length>16384){++dropped;return;}
                send(entry);++sent;if(state.first===null)state.first=sequence;state.last=sequence;
            } catch(_){++dropped;}
            finally {busy.delete(tid);this.lastError=savedError;}
        }
    });
    Interceptor.flush();
    // Initial listeners are installed while capture is disabled. Their common
    // coverage starts only at the record barrier activation below.
    if(active)state.from=new Date().toISOString();
}
function stop(reason) {
    active=false;const windows=[];
    for(const state of bindingStates.values()){const window=closeBinding(state);if(window)windows.push(window);}
    Interceptor.flush();
    send({kind:'closed',windows,droppedKnown:dropped,internalSuppressed:suppressed,reason});
}

function control(message) {
    if (message.type === 'lease') {
        lastLease = Date.now();
    } else if (message.type === 'resolve') {
        // Reached only after worker compared self-handshake with Observer values.
        if(readyResolved)throw new Error('PROTOCOL_ERROR');
        const bindings=resolveTimezoneProfile(resolverEnvironment).map(b=>{const state=describeBinding(b);return {token:state.token,binding:b};});
        readyResolved=true;send({kind:'bindings',bindings});
    } else if (message.type === 'record') {
        // Host registration ACK and start barrier precede this control message.
        if(!readyResolved || active)throw new Error('PROTOCOL_ERROR');
        for(const accepted of message.bindings){const state=bindingStates.get(accepted.token);if(!state)throw new Error('PROTOCOL_ERROR');state.bindingId=accepted.bindingId;}
        for(const state of bindingStates.values())install(state);
        active=true;const initialFrom=new Date().toISOString();
        for(const state of bindingStates.values())if(state.listener!==null)state.from=initialFrom;
        lastLease=Date.now();
        send({kind:'recording',windows:Array.from(bindingStates.values()).filter(s=>s.from!==null).map(s=>windowNotice(s,false))});
        considerBindings(); // Also catches a module loaded during the preparation barrier.
    } else if(message.type==='bindingAccepted') {
        const state=bindingStates.get(message.token);
        if(!active || !state || state.terminal)throw new Error('HOOK_INSTALL_FAILED');
        state.bindingId=message.bindingId;install(state);send({kind:'coverage',window:windowNotice(state,false)});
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
