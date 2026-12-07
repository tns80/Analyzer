import copy, json, pathlib

root = pathlib.Path(__file__).resolve().parents[1]
old = json.loads((root / 'tests/data/capability_report.schema.json').read_bytes())

def obj(props): return {'type': 'object', 'properties': props, 'required': list(props), 'additionalProperties': False}
def ref(name): return {'$ref': '#/definitions/' + name}
def nullable(s): return {'anyOf': [{'type': 'null'}, s]}
def string(n=256, pattern=None):
    x = {'type': 'string', 'minLength': 1, 'maxLength': n}
    if pattern: x['pattern'] = pattern
    return x
def enum(*v): return {'enum': list(v)}
def integer(maximum=18446744073709551615): return {'type': 'integer', 'minimum': 0, 'maximum': maximum}
def array(items, n): return {'type': 'array', 'items': items, 'maxItems': n}
boolean = {'type': 'boolean'}

sha = string(64, '^[0-9a-f]{64}$')
tid = string(66, '^t:[0-9a-f]{64}$')
rid = string(66, '^r:[0-9a-f]{64}$')
decimal = string(20, '^(0|[1-9][0-9]{0,19})$')
session = string(41, '^behavior:[0-9a-f]{32}$')
backendId = string(72, '^detours:[0-9a-f]{64}$')
arch = enum('x64', 'x86')

apis = [
    'GetLocalTime', 'GetTimeZoneInformation', 'GetDynamicTimeZoneInformation',
    'SystemTimeToTzSpecificLocalTime', 'GetTimeZoneInformationForYear',
    'SystemTimeToTzSpecificLocalTimeEx', 'TzSpecificLocalTimeToSystemTime',
    'TzSpecificLocalTimeToSystemTimeEx', 'FileTimeToLocalFileTime', 'LocalFileTimeToFileTime',
]
reg_apis = [
    'RegOpenKeyExW', 'RegOpenKeyExA', 'RegQueryValueExW', 'RegQueryValueExA', 'RegGetValueW', 'RegGetValueA'
]

defs = {}
defs['backend'] = obj({'id': backendId, 'provider': {'const': 'detours'}, 'version': {'const': '4.0.1'}, 'commit': {'const': 'e4bfd6b03e50de46b47abfbd1e46b384f0c5f833'}, 'architecture': arch, 'buildId': sha, 'dllSha256': sha})
defs['profile'] = obj({'id': {'const': 'v06-win32-tz-3'}, 'apis': {'const': apis}, 'registryApis': {'const': reg_apis}})
defs['process'] = obj({'processId': string(64, '^p:[1-9][0-9]*:[1-9][0-9]*$'), 'pid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'creationTimeTicks': decimal, 'architecture': arch, 'imagePath': string(4096), 'applicationSha256': sha, 'processEvidenceId': tid})
defs['trackedProcess'] = obj({'processId': string(64, '^p:[1-9][0-9]*:[1-9][0-9]*$'), 'pid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'parentPid': integer(4294967295), 'creationTimeTicks': decimal, 'architecture': arch, 'role': enum('root', 'child'), 'imagePath': nullable(string(4096)), 'applicationSha256': nullable(sha), 'ready': boolean, 'processEvidenceId': tid})
defs['childPropagation'] = obj({'requested': boolean, 'maxProcesses': {'const': 16}, 'attempted': integer(), 'succeeded': integer(), 'skipped': integer()})
defs['window'] = obj({'id': string(80), 'ready': boolean, 'gate': enum('not_opened', 'open', 'closed'), 'openedQpc': nullable(decimal), 'closedQpc': nullable(decimal), 'inflight': integer(4294967295), 'quiescence': enum('confirmed', 'unconfirmed'), 'drain': enum('confirmed', 'unconfirmed'), 'counterConsistency': boolean, 'integrity': enum('complete', 'incomplete'), 'startupCovered': boolean, 'closeReason': enum('not_opened', 'duration_elapsed', 'target_exited', 'user_stop', 'event_limit_reached', 'cancelled', 'failed')})
defs['callerModule'] = obj({'status': enum('resolved', 'unresolved'), 'name': nullable(string(260)), 'path': nullable(string(4096)), 'moduleEvidenceId': nullable(rid), 'reason': nullable(enum('ADDRESS_NOT_IN_OBSERVED_MODULES', 'RETURN_ADDRESS_UNAVAILABLE', 'MODULE_SNAPSHOT_UNAVAILABLE'))})
defs['event'] = obj({'eventId': string(80), 'sessionId': session, 'windowId': string(80), 'backendDescriptorId': backendId, 'processId': string(64), 'pid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'creationTimeTicks': decimal, 'architecture': arch, 'tid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'sequence': {'type': 'integer', 'minimum': 1, 'maximum': 18446744073709551615}, 'qpcTicks': decimal, 'receivedAt': string(64), 'apiId': integer(9), 'api': enum(*apis), 'timezoneArgument': enum('not_applicable', 'null', 'non_null'), 'timezoneContext': enum('system_default_requested', 'explicit_argument'), 'callerModule': ref('callerModule'), 'processEvidenceId': tid, 'evidenceId': tid})
defs['regEvent'] = obj({'eventId': string(80), 'sessionId': session, 'windowId': string(80), 'backendDescriptorId': backendId, 'processId': string(64), 'pid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'creationTimeTicks': decimal, 'architecture': arch, 'tid': {'type': 'integer', 'minimum': 1, 'maximum': 4294967295}, 'sequence': {'type': 'integer', 'minimum': 1, 'maximum': 18446744073709551615}, 'qpcTicks': decimal, 'receivedAt': string(64), 'regApiId': integer(5), 'regApi': enum(*reg_apis), 'keyCategory': enum('time_zone_information', 'time_zones'), 'keyPath': string(256), 'valueName': nullable(string(64)), 'callerModule': ref('callerModule'), 'processEvidenceId': tid, 'evidenceId': tid})
defs['loss'] = obj({**{k: integer() for k in ['produced', 'consumed', 'droppedKnown', 'queueLoss', 'contentionLoss', 'discardedKnown']}, 'retained': integer(1024), 'lossUnknown': boolean})
defs['finding'] = obj({'api': enum(*apis), 'status': enum('observed', 'not_observed_in_window', 'unknown'), 'evidenceIds': {**array(tid, 1024), 'uniqueItems': True}})
defs['regFindings'] = obj({'requested': boolean, 'status': enum('not_requested', 'observed', 'not_observed_in_window', 'unknown'), 'observedKeys': {**array(string(256), 1024), 'uniqueItems': True}, 'evidenceIds': {**array(tid, 1024), 'uniqueItems': True}})
defs['cleanup'] = obj({'status': enum('not_run', 'confirmed', 'unconfirmed'), 'targetExited': boolean, 'resourcesReleased': boolean, 'jobObjectBound': boolean})
defs['behavior'] = obj({'status': enum('not_run', 'unavailable', 'failed', 'partial', 'complete'), 'session': nullable(session), 'backend': nullable(ref('backend')), 'profile': ref('profile'), 'process': nullable(ref('process')), 'processes': array(ref('trackedProcess'), 16), 'childPropagation': ref('childPropagation'), 'window': nullable(ref('window')), 'events': array(ref('event'), 1024), 'loss': nullable(ref('loss')), 'findings': array(ref('finding'), 10), 'registryEvents': array(ref('regEvent'), 1024), 'registryLoss': nullable(ref('loss')), 'registryFindings': ref('regFindings'), 'cleanup': ref('cleanup')})
defs['identityEvidence'] = obj({'id': tid, 'source': {'const': 'trace'}, 'kind': {'const': 'process_identity_verified'}, 'method': {'const': 'retained_launch_handle_query'}, 'subject': obj({'processId': string(64), 'pid': integer(4294967295)}), 'observation': obj({'sessionId': session}), 'value': obj({'creationTimeTicks': decimal, 'architecture': arch, 'imagePath': nullable(string(4096)), 'applicationSha256': nullable(sha)}), 'meaning': {'const': 'process_identity_verified_for_session'}, 'provenance': obj({'backendDescriptorId': backendId})})
defs['apiEvidence'] = obj({'id': tid, 'source': {'const': 'trace'}, 'kind': {'const': 'api_entry_observed'}, 'method': {'const': 'function_entry_interception'}, 'subject': obj({'processId': string(64), 'pid': integer(4294967295), 'tid': integer(4294967295)}), 'observation': obj({'sessionId': session, 'windowId': string(80), 'qpcTicks': decimal, 'receivedAt': string(64)}), 'value': obj({'eventId': string(80), 'apiId': integer(9), 'api': enum(*apis), 'timezoneArgument': enum('not_applicable', 'null', 'non_null'), 'timezoneContext': enum('system_default_requested', 'explicit_argument')}), 'meaning': {'const': 'api_entry_observed_in_window'}, 'provenance': obj({'backendDescriptorId': backendId, 'processEvidenceId': tid, 'callerModuleEvidenceId': nullable(rid)})})
defs['regEvidence'] = obj({'id': tid, 'source': {'const': 'trace'}, 'kind': {'const': 'registry_timezone_access'}, 'method': {'const': 'registry_api_interception'}, 'subject': obj({'processId': string(64), 'pid': integer(4294967295), 'tid': integer(4294967295)}), 'observation': obj({'sessionId': session, 'windowId': string(80), 'qpcTicks': decimal, 'receivedAt': string(64)}), 'value': obj({'eventId': string(80), 'regApiId': integer(5), 'regApi': enum(*reg_apis), 'keyCategory': enum('time_zone_information', 'time_zones'), 'keyPath': string(256), 'valueName': nullable(string(64))}), 'meaning': {'const': 'whitelisted_timezone_registry_access_observed'}, 'provenance': obj({'backendDescriptorId': backendId, 'processEvidenceId': tid, 'callerModuleEvidenceId': nullable(rid)})})

props = copy.deepcopy(old['properties'])
for k in ['trace', 'traceFindings']: props.pop(k)
props['schemaRevision'] = {'const': 8}
props['analyzerVersion'] = {'const': '0.6.0'}
props['capabilities']['properties']['apiTrace'] = {'const': True}
props['capabilities']['properties']['registryTrace'] = {'const': True}
props['analysis']['properties']['mode'] = enum('static', 'runtime_observation', 'static_runtime', 'runtime_behavioral', 'static_runtime_behavioral', 'controlled_runtime_behavioral')
props['analysis']['properties']['exitCode'] = enum(0, 2, 3, 4, 5, 6, 7, 8)
props['analysis']['properties']['exitFacts'] = obj({'argument': boolean, 'input': enum(0, 3, 4, 7), 'internal': boolean, 'output': boolean, 'observe': boolean})
props['analysis']['required'] += ['exitCode', 'exitFacts']
props['request'] = obj({'entry': enum('analyze', 'observe', 'trace', 'run'), 'input': enum('exe', 'pid', 'baseline'), 'pidSelected': boolean})
props['behavioralObservation'] = ref('behavior')
props['evidence'] = {'type': 'array', 'items': {'anyOf': [{'type': 'object', 'properties': {'source': enum('static', 'runtime')}, 'required': ['source']}, ref('identityEvidence'), ref('apiEvidence'), ref('regEvidence')]}}

b_row = obj({'id': {'const': 'runtime.timezone_api_observation'}, 'source': {'const': 'trace'}, 'provider': {'const': 'detours'}, 'requested': boolean, 'availability': enum('AVAILABLE', 'UNAVAILABLE'), 'status': enum('COMPLETE', 'PARTIAL', 'FAILED', 'UNAVAILABLE', 'NOT_REQUESTED'), 'origin': enum('COLLECTED', 'NONE'), 'reason': nullable(obj({'code': string(64, '^[A-Z0-9_]+$'), 'message': string(256)})), 'evidenceProduced': integer(1040), 'outputPaths': {**array({'const': '/behavioralObservation'}, 1), 'uniqueItems': True}, 'limitations': {**array(string(64, '^[A-Z0-9_]+$'), 8), 'uniqueItems': True}})
r_row = obj({'id': {'const': 'trace.registry'}, 'source': {'const': 'trace'}, 'provider': {'const': 'detours'}, 'requested': boolean, 'availability': enum('AVAILABLE', 'UNAVAILABLE'), 'status': enum('COMPLETE', 'PARTIAL', 'FAILED', 'UNAVAILABLE', 'NOT_REQUESTED'), 'origin': enum('COLLECTED', 'NONE'), 'reason': nullable(obj({'code': string(64, '^[A-Z0-9_]+$'), 'message': string(256)})), 'evidenceProduced': integer(1024), 'outputPaths': {**array({'const': '/behavioralObservation/registryEvents'}, 1), 'uniqueItems': True}, 'limitations': {**array(string(64, '^[A-Z0-9_]+$'), 8), 'uniqueItems': True}})
props['capabilityResults']['items'][8] = b_row
props['capabilityResults']['items'][9] = r_row

schema = {
    '$schema': 'http://json-schema.org/draft-07/schema#',
    'title': 'Analyzer revision8 V0.6 contract; relationships validated by rev8_contract',
    'type': 'object',
    'properties': props,
    'required': [k for k in old['required'] if k not in ['trace', 'traceFindings']] + ['request', 'behavioralObservation'],
    'additionalProperties': False,
    'definitions': defs
}
p = root / 'schema/report-revision8.schema.json'
p.parent.mkdir(exist_ok=True)
p.write_text(json.dumps(schema, indent=2) + '\n', encoding='utf-8')
print('Generated self-contained revision8 schema.')
