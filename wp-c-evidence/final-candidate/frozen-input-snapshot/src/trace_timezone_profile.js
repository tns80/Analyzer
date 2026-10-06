// Fixed tz-core-1 metadata and resolver. Embedded by the policy worker only.
// No caller-supplied APIs, addresses, scripts, or loader operation.
'use strict';
const timezoneProfile = Object.freeze([
    ['GetTimeZoneInformation', null], ['GetDynamicTimeZoneInformation', null],
    ['GetTimeZoneInformationForYear', 1], ['GetLocalTime', null],
    ['SystemTimeToTzSpecificLocalTime', 0], ['SystemTimeToTzSpecificLocalTimeEx', 0],
    ['TzSpecificLocalTimeToSystemTime', 0], ['TzSpecificLocalTimeToSystemTimeEx', 0],
    ['FileTimeToLocalFileTime', null],
    ['_localtime32', null], ['_localtime32_s', null], ['_localtime64', null], ['_localtime64_s', null],
    ['_mktime32', null], ['_mktime64', null], ['_tzset', null],
    ['_get_timezone', null], ['_get_daylight', null], ['_get_dstbias', null]
].map(([api, timezoneIndex], index) => Object.freeze({api, timezoneIndex,
    apiModule: index < 9 ? 'kernel32.dll' : 'ucrtbase.dll',
    exportModules: Object.freeze(index < 9 ? ['kernelbase.dll', 'kernel32.dll'] : ['ucrtbase.dll'])})));
function timezoneContext(binding, args) {
    if (binding.apiCandidates.length !== 1) return 'unknown';
    const item = timezoneProfile.find(item => item.api === binding.api);
    if (!item || item.apiModule === 'ucrtbase.dll') return 'unknown';
    if (item.timezoneIndex !== null) return args[item.timezoneIndex].isNull() ? 'system_default_requested' : 'explicit_argument';
    return 'system_default_requested';
}
function resolveTimezoneProfile(environment) {
    const resolved = [];
    // The fixed test descriptor exists only in the separately compiled test script.
    // No runtime request may provide descriptors, module names, exports or addresses.
    const items=typeof lifecycleProbeProfile!=='undefined' ? timezoneProfile.concat(lifecycleProbeProfile) :
        typeof config!=='undefined' && config.minimalSmoke===true ? timezoneProfile.filter(item=>item.api==='GetLocalTime') : timezoneProfile;
    for (const item of items) {
        let exporting = null, address = null;
        for (const name of item.exportModules) {
            const module = environment.module(name);
            if (!module) continue;
            const found = environment.exportAddress(module, item.api);
            if (found !== null) { exporting = module;address = found;break; }
        }
        const implementation = address === null ? null : environment.implementation(address);
        const chain = [];let known = true, invalid = false;
        if (exporting !== null) {
            let module = exporting, symbol = item.api;const visited = new Set();
            for (;;) {
                const key = module.path.toLowerCase() + '!' + symbol;
                if (visited.has(key)) { invalid = true;break; }
                visited.add(key);
                const forwarder = environment.forwarder(module, symbol);
                if (forwarder === undefined) { known = false;break; }
                if (forwarder === null) break;
                if (chain.length === 8) { invalid = true;break; }
                chain.push({module: module.name.toLowerCase(), symbol, forwarderTarget: forwarder});
                const dot = forwarder.lastIndexOf('.');
                if (dot <= 0 || dot === forwarder.length - 1) { known = false;break; }
                const name = forwarder.slice(0, dot).toLowerCase();symbol = forwarder.slice(dot + 1);
                module = environment.module(name.endsWith('.dll') ? name : name + '.dll');
                if (!module) { known = false;break; }
            }
        }
        resolved.push({api: item.api, apiCandidates: [item.api], apiModule: item.apiModule,
            exportModule: exporting ? exporting.name.toLowerCase() : null, exportModulePath: exporting ? exporting.path : null,
            implementationModule: implementation ? implementation.name.toLowerCase() : null,
            implementationModulePath: implementation ? implementation.path : null,
            address: implementation && !invalid ? environment.hex(address) : null, generation: 0,
            resolution: !implementation || invalid ? 'unresolved' : !known ? 'resolved_address_chain_unknown' :
                chain.length ? 'forwarder_resolved' : exporting.path.toLowerCase() === implementation.path.toLowerCase() ?
                    'export_address' : 'resolved_address_chain_unknown', forwarderChain: known ? chain : []});
    }
    // Each actual address receives exactly one listener, including cross-library aliases.
    const groups = new Map();const missing = [];
    for (const binding of resolved) {
        if (binding.address === null) { missing.push(binding);continue; }
        if (!groups.has(binding.address)) groups.set(binding.address, []);
        groups.get(binding.address).push(binding);
    }
    const bindings = [];
    for (const aliases of groups.values()) {
        const binding = {...aliases[0]};binding.apiCandidates = aliases.map(b => b.api).sort();
        if (aliases.length > 1) {
            binding.api = null;
            if (aliases.some(b => b.apiModule !== binding.apiModule)) binding.apiModule = null;
        }
        bindings.push(binding);
    }
    return bindings.concat(missing);
}
