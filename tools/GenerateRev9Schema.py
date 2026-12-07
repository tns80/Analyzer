import copy, json, pathlib

root = pathlib.Path(__file__).resolve().parents[1]
schema = json.loads((root / 'schema/report-revision8.schema.json').read_bytes())

def obj(props): return {'type': 'object', 'properties': props, 'required': list(props), 'additionalProperties': False}
def array(items, n): return {'type': 'array', 'items': items, 'maxItems': n}
def enum(*v): return {'enum': list(v)}
def string(n=256): return {'type': 'string', 'minLength': 1, 'maxLength': n}

ext_apis = ['RtlQueryTimeZoneInformation', '_tzset', '_localtime64_s']
all_apis = schema['definitions']['profile']['properties']['apis']['const'] + ext_apis

schema['title'] = 'Analyzer revision9 V1.0 contract; relationships validated by rev9_contract'
schema['properties']['schemaRevision'] = {'const': 9}
schema['properties']['analyzerVersion'] = {'const': '1.0.0'}
schema['properties']['rulesetVersion'] = {'const': '1.0-r1'}

defs = schema['definitions']
defs['profile']['properties']['id'] = {'const': 'v10-win32-tz-4'}
defs['profile']['properties']['extendedApis'] = {'const': ext_apis}
defs['profile']['required'] = ['id', 'apis', 'extendedApis', 'registryApis']
defs['extendedApisState'] = obj({'requested': {'type': 'boolean'}, 'attachedApis': array(enum(*ext_apis), 3)})
defs['event']['properties']['apiId'] = {'type': 'integer', 'minimum': 0, 'maximum': 12}
defs['event']['properties']['api'] = enum(*all_apis)
defs['apiEvidence']['properties']['value']['properties']['apiId'] = {'type': 'integer', 'minimum': 0, 'maximum': 12}
defs['apiEvidence']['properties']['value']['properties']['api'] = enum(*all_apis)
defs['finding']['properties']['api'] = enum(*all_apis)
defs['behavior']['properties']['extendedApis'] = {'$ref': '#/definitions/extendedApisState'}
defs['behavior']['properties']['findings'] = array({'$ref': '#/definitions/finding'}, 13)
defs['behavior']['required'].append('extendedApis')

schema['properties']['processModel'] = obj({
    'type': enum('unknown', 'single_process_observed', 'multi_process_observed'),
    'observedProcessCount': {'type': 'integer', 'minimum': 0, 'maximum': 10000},
    'hasChildProcesses': {'type': 'boolean'},
    'architectures': array(enum('x64', 'x86', 'arm64'), 4),
    'evidenceIds': array(string(68), 1024),
})
schema['properties']['recommendedAdapters'] = array(obj({
    'adapterId': string(64),
    'category': string(64),
    'priority': {'type': 'integer', 'minimum': 1, 'maximum': 10},
    'applicability': enum('confirmed_by_behavior', 'suggested_by_static_and_runtime', 'suggested_by_static_only'),
    'targetArchitectures': array(enum('x64', 'x86', 'arm64'), 4),
    'observedCallers': array(string(260), 256),
    'rationale': string(512),
    'supportingEvidenceIds': {'type': 'array', 'items': string(68), 'minItems': 1, 'maxItems': 2048},
    'caveats': array(string(512), 16),
}), 32)

out = root / 'schema/report-revision9.schema.json'
out.write_text(json.dumps(schema, indent=2) + '\n', encoding='utf-8')
print('Generated self-contained revision9 schema.')
