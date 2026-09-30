// Compiled-in tz-core-1 only. No user script, registry, arbitrary API or plugin input.
const timezoneProfile = Object.freeze([
    {api: 'GetTimeZoneInformation', apiModule: 'kernel32.dll', context: 'system_default_requested'},
    {api: 'GetDynamicTimeZoneInformation', apiModule: 'kernel32.dll', context: 'system_default_requested'},
    {api: 'GetTimeZoneInformationForYear', apiModule: 'kernel32.dll', argument: 1},
    {api: 'GetLocalTime', apiModule: 'kernel32.dll', context: 'system_default_requested'},
    {api: 'SystemTimeToTzSpecificLocalTime', apiModule: 'kernel32.dll', argument: 0},
    {api: 'SystemTimeToTzSpecificLocalTimeEx', apiModule: 'kernel32.dll', argument: 0},
    {api: 'TzSpecificLocalTimeToSystemTime', apiModule: 'kernel32.dll', argument: 0},
    {api: 'TzSpecificLocalTimeToSystemTimeEx', apiModule: 'kernel32.dll', argument: 0},
    {api: 'FileTimeToLocalFileTime', apiModule: 'kernel32.dll', context: 'system_default_requested'},
    {api: '_localtime32', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_localtime32_s', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_localtime64', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_localtime64_s', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_mktime32', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_mktime64', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_tzset', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_get_timezone', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_get_daylight', apiModule: 'ucrtbase.dll', context: 'unknown'},
    {api: '_get_dstbias', apiModule: 'ucrtbase.dll', context: 'unknown'}
]);
function timezoneContextFor(candidates, args) {
    const semantics = candidates.map(c => c.argument === undefined ? c.context : 'argument:' + c.argument);
    if (semantics.some(s => s !== semantics[0])) return 'unknown';
    const first = candidates[0];
    if (first.argument === undefined) return first.context;
    // Pointer classification only: never dereference or serialize input structures.
    return args[first.argument].isNull() ? 'system_default_requested' : 'explicit_argument';
}

// Private resolver seam: loaded modules only, no LoadLibrary or instruction scan.
// lookup returns an actual export address, an observed PE forwarder string, or null.
function resolveTimezoneExport(module, symbol, lookup, findModule) {
    const chain = [];
    const visited = new Set();
    let current = module;
    let name = symbol;
    for (let hop = 0; hop <= 8; ++hop) {
        const key = current.name.toLowerCase() + '!' + name;
        if (visited.has(key)) return {address: null, chain: [], reason: 'FORWARDER_CYCLE'};
        visited.add(key);
        const entry = lookup(current, name);
        if (entry === null) return {address: null, chain: [], reason: 'EXPORT_UNAVAILABLE'};
        if (entry.forwarder === null) return {address: entry.address, chain, reason: null};
        if (hop === 8) return {address: null, chain: [], reason: 'FORWARDER_DEPTH'};
        const dot = entry.forwarder.lastIndexOf('.');
        if (dot < 1 || dot === entry.forwarder.length - 1) return {address: null, chain: [], reason: 'FORWARDER_INVALID'};
        chain.push({module: current.name.toLowerCase(), symbol: name, forwarderTarget: entry.forwarder});
        name = entry.forwarder.slice(dot + 1);
        const target = entry.forwarder.slice(0, dot);
        current = findModule(target.toLowerCase().endsWith('.dll') ? target : target + '.dll');
        if (current === null) {
            // e.g. API-set host mapping known to the loader, but not proved by
            // this PE chain. Preserve actual resolved address without inventing it.
            return {address: entry.address, chain: [], reason: entry.address === null ? 'FORWARDER_UNAVAILABLE' : 'CHAIN_UNKNOWN'};
        }
    }
    throw new Error('unreachable forwarder bound');
}
function groupTimezoneExports(resolved) {
    const groups = new Map();
    for (const row of resolved) {
        const key = row.address === null ? 'unresolved:' + row.spec.api : row.address.toString();
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(row);
    }
    return Array.from(groups.values(), rows => {
        rows.sort((a, b) => a.spec.api < b.spec.api ? -1 : a.spec.api > b.spec.api ? 1 : 0);
        const candidates = rows.map(r => r.spec);
        return {rows, candidates, api: rows.length === 1 ? rows[0].spec.api : null,
            apiCandidates: rows.map(r => r.spec.api),
            apiModule: rows.every(r => r.spec.apiModule === rows[0].spec.apiModule) ? rows[0].spec.apiModule : null};
    });
}
