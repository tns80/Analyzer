import json, pathlib

root = pathlib.Path(__file__).resolve().parents[1]
schema = json.loads((root / 'schema/report-revision10.schema.json').read_bytes())

def array(items, n): return {'type': 'array', 'items': items, 'maxItems': n}
def enum(*v): return {'enum': list(v)}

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
    'GetDynamicTimeZoneInformationEffectiveYears',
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

schema['title'] = 'Analyzer revision11 V1.1.1 contract; relationships validated by rev11_contract'
schema['properties']['schemaRevision'] = {'const': 11}
schema['properties']['analyzerVersion'] = {'const': '1.1.1'}
schema['properties']['rulesetVersion'] = {'const': '1.1-r2'}

defs = schema['definitions']
defs['profile']['properties']['id'] = {'const': 'v11-win32-tz-6'}
defs['profile']['properties']['apis'] = {'const': core_apis}
defs['event']['properties']['api'] = enum(*all_apis)
defs['apiEvidence']['properties']['value']['properties']['api'] = enum(*all_apis)
defs['finding']['properties']['api'] = enum(*all_apis)

bo = defs['behavior']
bo['properties']['attachedCoreApis'] = array(enum(*core_apis), len(core_apis))
if 'attachedCoreApis' not in bo['required']:
    bo['required'].append('attachedCoreApis')

out = root / 'schema/report-revision11.schema.json'
out.write_text(json.dumps(schema, indent=2) + '\n', encoding='utf-8')
print('Generated self-contained revision11 schema.')
