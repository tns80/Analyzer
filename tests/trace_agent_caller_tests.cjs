// TEST_SEAM, no Frida/target. Execute the actual fixed-agent caller and onEnter
// source with controlled module notifications and pointers, including failures.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const source = fs.readFileSync('src/trace_agent_bringup.js', 'utf8');
class Pointer {
    constructor(n) { this.n = BigInt(n); }
    add(n) { return new Pointer(this.n + BigInt(n)); }
    sub(p) { return new Pointer(this.n - p.n); }
    compare(p) { return this.n < p.n ? -1 : this.n > p.n ? 1 : 0; }
    toString() { return '0x' + this.n.toString(16); }
}
let observer;
const entries = [];
const context = vm.createContext({Process: {id: 42, attachModuleObserver(c) { observer = c; return {}; }},
    readyResolved:false,bindingStates:new Map(),timezoneContext:()=> 'system_default_requested',
    recv(){},send: e => {if(e.kind==='entries')entries.push(...e.entries);}, hex: p => '0x' + p.n.toString(16).padStart(16, '0')});
const start = source.indexOf('const modules = new Map();');
const end = source.indexOf('// Read only bounded PE export metadata');
assert(start > 0 && end > start);
vm.runInContext(source.slice(start, end), context);
vm.runInContext("let active=true;let seq={n:0,add(n){this.n+=n;return this;},toString(){return String(this.n);}};let sent=0,dropped=0,suppressed=0;const busy=new Set();const state={terminal:false,bindingId:'test',binding:{},first:null,last:null};", context);
vm.runInContext("bindingStates.set('test',state);",context);
vm.runInContext(source.slice(source.indexOf('const eventQueue = [];'),source.indexOf('function logicalKey')),context);
vm.runInContext(source.slice(source.indexOf('function control(message)'),source.indexOf('recv(control);\nsetInterval')),context);
const body = source.split('        onEnter(args) {')[1].split('\n        }\n    });')[0];
assert(body.includes('callerAt(this.returnAddress)'));
vm.runInContext('function enter(args){' + body + '\n}', context);
const mod = {base: new Pointer(0x1000), size: 0x100, name: 'caller_a.dll', path: 'C:\\owned\\caller_a.dll'};
const call = (address) => {
    const receiver = {returnAddress: new Pointer(address), threadId: 7, lastError: 123};
    context.enter.call(receiver);context.flushEvents();context.control({type:'eventsAccepted',lastSequence:entries.at(-1).sequence,accepted:[{bindingId:entries.at(-1).bindingId,sequence:entries.at(-1).sequence}]});
    assert.equal(receiver.lastError, 123);
    return entries.at(-1);
};
observer.onAdded(mod);
assert.equal(call(0x1030).callerGeneration, 0);
observer.onRemoved(mod);
assert.equal(call(0x1030).callerStatus, 'unknown');
observer.onAdded(mod);
assert.equal(call(0x1030).callerGeneration, 1);
assert.equal(call(0x1100).callerStatus, 'unknown'); // Exclusive upper bound.
const bad = {base: new Pointer(0x2000), size: 0x100, name: 'long.dll', path: 'x'.repeat(8193)};
observer.onAdded(bad);
assert.equal(call(0x2010).callerReason, 'PATH_NOT_RELIABLE');
vm.runInContext("modules.set('fault', {base:{n:0x3000n,add(){throw new Error('controlled query failure');}},size:256});", context);
const failed = call(0x3010);
assert.equal(failed.kind, 'entry');assert.equal(failed.callerStatus, 'failed');
for (const key of ['callerModule', 'callerModulePath', 'callerRva', 'callerGeneration']) assert.equal(failed[key], null);
assert.equal(entries.length, 6);assert.equal(vm.runInContext('dropped', context), 0);
assert.deepEqual(entries.map(e => e.sequence), ['1','2','3','4','5','6']);
console.log(JSON.stringify({status:'PASS',kind:'TEST_SEAM',checks:6,sourceSha256:crypto.createHash('sha256').update(source).digest('hex'),
    nodeVersion:process.version,nodeExecutable:process.execPath,nodeSha256:crypto.createHash('sha256').update(fs.readFileSync(process.execPath)).digest('hex')},null,2));
