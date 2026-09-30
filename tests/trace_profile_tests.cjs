// Actual private profile logic with controlled export snapshots; no real attach.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const source = fs.readFileSync('src/trace_profile.js', 'utf8');
const context = vm.createContext({});
vm.runInContext(source, context);
const profile = vm.runInContext('timezoneProfile', context);
assert.equal(profile.length, 19);
assert.equal(new Set(profile.map(p => p.api)).size, 19);
assert.equal(profile.filter(p => p.apiModule === 'kernel32.dll').length, 9);
assert.equal(profile.filter(p => p.apiModule === 'ucrtbase.dll').length, 10);
assert.equal(profile.filter(p => p.argument !== undefined).length, 5);
let checks = 5;
for (const item of profile) {
    for (const isNull of [false, true]) {
        const args = new Proxy({}, {get(_, index) {
            assert.equal(Number(index), item.argument);
            return {isNull: () => isNull, readPointer() {throw new Error('must not dereference');}};
        }});
        assert.equal(context.timezoneContextFor([item], args), item.argument === undefined ? item.context :
            isNull ? 'system_default_requested' : 'explicit_argument');++checks;
    }
}
assert.equal(context.timezoneContextFor([profile[0], profile[2]], {}), 'unknown');++checks;
let table = {};
const module = name => ({name});
const lookup = (m, name) => table[m.name + '!' + name] ?? null;
const find = name => module(name);
table['a.dll!f'] = {address: '0x1000', forwarder: null};
assert.equal(context.resolveTimezoneExport(module('a.dll'), 'f', lookup, find).address, '0x1000');++checks;
table['a.dll!f'] = {address: '0x1000', forwarder: 'b.f'};
table['b.dll!f'] = {address: '0x1000', forwarder: 'a.f'};
assert.equal(context.resolveTimezoneExport(module('a.dll'), 'f', lookup, find).reason, 'FORWARDER_CYCLE');++checks;
table = {};
for (let i = 0; i < 8; ++i) table[`m${i}.dll!f`] = {address: '0x2000', forwarder: `m${i+1}.f`};
table['m8.dll!f'] = {address: '0x2000', forwarder: null};
let result = context.resolveTimezoneExport(module('m0.dll'), 'f', lookup, find);
assert.equal(result.chain.length, 8);assert.equal(result.address, '0x2000');++checks;
table['m8.dll!f'] = {address: '0x2000', forwarder: 'm9.f'};
assert.equal(context.resolveTimezoneExport(module('m0.dll'), 'f', lookup, find).reason, 'FORWARDER_DEPTH');++checks;
table = {'a.dll!f': {address: '0x3000', forwarder: 'api-ms-win-core-timezone-l1-1-0.f'}};
result = context.resolveTimezoneExport(module('a.dll'), 'f', lookup, () => null);
assert.equal(result.reason, 'CHAIN_UNKNOWN');assert.equal(result.address, '0x3000');assert.equal(result.chain.length, 0);++checks;
const grouped = context.groupTimezoneExports([
    {address:'0x4000',spec:profile[3]}, {address:'0x4000',spec:profile[0]},
    {address:null,spec:profile[9]}, {address:null,spec:profile[10]}]);
assert.equal(grouped.length, 3);assert.equal(grouped[0].api, null);
assert.equal(JSON.stringify(grouped[0].apiCandidates), '["GetLocalTime","GetTimeZoneInformation"]');++checks;
console.log(JSON.stringify({status:'PASS',kind:'TEST_SEAM',checks,
    sourceSha256:crypto.createHash('sha256').update(source).digest('hex'),nodeVersion:process.version,
    nodeExecutable:process.execPath,nodeSha256:crypto.createHash('sha256').update(fs.readFileSync(process.execPath)).digest('hex')}, null, 2));
