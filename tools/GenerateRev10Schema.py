import json, pathlib

root = pathlib.Path(__file__).resolve().parents[1]
schema = json.loads((root / 'schema/report-revision9.schema.json').read_bytes())

def obj(props): return {'type': 'object', 'properties': props, 'required': list(props), 'additionalProperties': False}
def array(items, n): return {'type': 'array', 'items': items, 'maxItems': n}
def enum(*v): return {'enum': list(v)}
def string(n=256): return {'type': 'string', 'minLength': 1, 'maxLength': n}
def u64(): return {'type': 'integer', 'minimum': 0, 'maximum': 18446744073709551615}
def u32(): return {'type': 'integer', 'minimum': 0, 'maximum': 4294967295}
def ticks(): return {'type': 'string', 'minLength': 1, 'maxLength': 20, 'pattern': '^(0|[1-9][0-9]{0,19})$'}
def trace_id(): return {'type': 'string', 'minLength': 1, 'maxLength': 66, 'pattern': '^t:[0-9a-f]{64}$'}
def caller_ev_id(): return {'anyOf': [{'type': 'null'}, {'type': 'string', 'minLength': 1, 'maxLength': 66, 'pattern': '^(r|t):[0-9a-f]{64}$'}]}

core_apis = [
    'GetLocalTime',
    'GetTimeZoneInformation',
    'GetDynamicTimeZoneInformation',
    'SystemTimeToTzSpecificLocalTime',
    'GetTimeZoneInformationForYear',
    'SystemTimeToTzSpecificLocalTimeEx',
    'TzSpecificLocalTimeToSystemTime',
    'TzSpecificLocalTimeToSystemTimeEx',
    'FileTimeToLocalFileTime',
    'LocalFileTimeToFileTime',
    'EnumDynamicTimeZoneInformation',
    'GetDynamicTimeZoneInformationEffectiveName',
]
ext_apis = [
    'RtlQueryTimeZoneInformation',
    '_tzset',
    '_localtime64_s',
    '_localtime64',
    '_localtime32_s',
    '_mktime64',
    '_get_timezone',
    '_get_daylight',
    '_get_dstbias',
]
all_apis = core_apis + ext_apis
reg_apis = [
    'RegOpenKeyExW',
    'RegOpenKeyExA',
    'RegQueryValueExW',
    'RegQueryValueExA',
    'RegGetValueW',
    'RegGetValueA',
    'NtOpenKey',
    'NtOpenKeyEx',
    'NtQueryValueKey',
]

schema['title'] = 'Analyzer revision10 V1.1 contract; relationships validated by rev10_contract'
schema['properties']['schemaRevision'] = {'const': 10}
schema['properties']['analyzerVersion'] = {'const': '1.1.0'}
schema['properties']['rulesetVersion'] = {'const': '1.1-r1'}

defs = schema['definitions']
defs['profile']['properties']['id'] = {'const': 'v11-win32-tz-5'}
defs['profile']['properties']['apis'] = {'const': core_apis}
defs['profile']['properties']['extendedApis'] = {'const': ext_apis}
defs['profile']['properties']['registryApis'] = {'const': reg_apis}
defs['extendedApisState'] = obj({'requested': {'type': 'boolean'}, 'attachedApis': array(enum(*ext_apis), len(ext_apis))})

defs['childPropagation'] = obj({
    'requested': {'type': 'boolean'},
    'maxProcesses': {'const': 64},
    'attempted': u64(),
    'succeeded': u64(),
    'skipped': u64(),
    'skipReasons': obj({
        'cig': u64(),
        'crossArch': u64(),
        'tableFull': u64(),
        'other': u64(),
    }),
})

defs['moduleLoad'] = obj({
    'processId': string(64),
    'pid': u32(),
    'creationTimeTicks': ticks(),
    'name': string(260),
    'path': string(4096),
    'baseAddress': string(32),
    'size': {'type': 'integer', 'minimum': 1, 'maximum': 18446744073709551615},
    'qpcTicks': ticks(),
    'processEvidenceId': trace_id(),
    'evidenceId': trace_id(),
})

defs['moduleLoadEvidence'] = obj({
    'id': trace_id(),
    'source': {'const': 'trace'},
    'kind': {'const': 'module_load_observed'},
    'method': {'const': 'ldr_dll_notification'},
    'subject': obj({'processId': string(64), 'pid': u32()}),
    'observation': obj({
        'sessionId': {'type': 'string', 'minLength': 1, 'maxLength': 41, 'pattern': '^behavior:[0-9a-f]{32}$'},
        'qpcTicks': ticks(),
    }),
    'value': obj({
        'name': string(260),
        'path': string(4096),
        'baseAddress': string(32),
        'size': {'type': 'integer', 'minimum': 1, 'maximum': 18446744073709551615},
    }),
    'meaning': {'const': 'dynamic_module_load_observed_in_session'},
    'provenance': obj({
        'backendDescriptorId': {'type': 'string', 'minLength': 1, 'maxLength': 72, 'pattern': '^detours:[0-9a-f]{64}$'},
        'processEvidenceId': trace_id(),
    }),
})

defs['callerModule']['properties']['moduleEvidenceId'] = caller_ev_id()
defs['apiEvidence']['properties']['provenance']['properties']['callerModuleEvidenceId'] = caller_ev_id()
defs['regEvidence']['properties']['provenance']['properties']['callerModuleEvidenceId'] = caller_ev_id()

defs['event']['properties']['apiId'] = {'type': 'integer', 'minimum': 0, 'maximum': len(all_apis) - 1}
defs['event']['properties']['api'] = enum(*all_apis)
defs['apiEvidence']['properties']['value']['properties']['apiId'] = {'type': 'integer', 'minimum': 0, 'maximum': len(all_apis) - 1}
defs['apiEvidence']['properties']['value']['properties']['api'] = enum(*all_apis)
defs['finding']['properties']['api'] = enum(*all_apis)

defs['regEvent']['properties']['regApiId'] = {'type': 'integer', 'minimum': 0, 'maximum': len(reg_apis) - 1}
defs['regEvent']['properties']['regApi'] = enum(*reg_apis)
defs['regEvidence']['properties']['value']['properties']['regApiId'] = {'type': 'integer', 'minimum': 0, 'maximum': len(reg_apis) - 1}
defs['regEvidence']['properties']['value']['properties']['regApi'] = enum(*reg_apis)

defs['behavior']['properties']['processes']['maxItems'] = 64
defs['behavior']['properties']['findings'] = array({'$ref': '#/definitions/finding'}, len(all_apis))
defs['behavior']['properties']['moduleLoads'] = array({'$ref': '#/definitions/moduleLoad'}, 256)
defs['behavior']['properties']['tzEnvPresent'] = {'type': 'boolean'}
for req_field in ('moduleLoads', 'tzEnvPresent'):
    if req_field not in defs['behavior']['required']:
        defs['behavior']['required'].append(req_field)

ev_anyof = schema['properties']['evidence']['items']['anyOf']
if {'$ref': '#/definitions/moduleLoadEvidence'} not in ev_anyof:
    ev_anyof.append({'$ref': '#/definitions/moduleLoadEvidence'})

out = root / 'schema/report-revision10.schema.json'
out.write_text(json.dumps(schema, indent=2) + '\n', encoding='utf-8')
print('Generated self-contained revision10 schema.')
