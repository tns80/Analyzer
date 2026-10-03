"""Frozen revision4 type projection. Relational/fact-source rules use C++ too."""
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
defs = {}

def ref(name):
    return {"$ref": "#/$defs/" + name}

def nullable(value):
    return {"anyOf": [value, {"type": "null"}]}

def obj(**properties):
    return {"type": "object", "required": list(properties), "additionalProperties": False, "properties": properties}

def array(items, **limits):
    return {"type": "array", "items": items, **limits}

def enum(*values):
    return {"enum": list(values)}

def integer(maximum=18446744073709551615, minimum=0):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}

text = {"type": "string", "minLength": 1, "maxLength": 8192}
strings = array(text, uniqueItems=True)
boolean = {"type": "boolean"}
utc = {"type": "string", "format": "date-time", "pattern": r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?([Zz]|\+00:00)$"}
hash256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
address = {"type": "string", "pattern": "^0x[0-9a-f]{16}$"}
u64 = {"type": "string", "pattern": "^(0|[1-9][0-9]{0,19})$"}
positive_u64 = {"type": "string", "pattern": "^[1-9][0-9]{0,19}$"}
pid = integer(4294967295, 1)
process_id = {"type": "string", "pattern": "^p:[1-9][0-9]*:[1-9][0-9]*$"}
session_id = {"type": "string", "pattern": "^trace:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}
def hashed(prefix):
    return {"type": "string", "pattern": "^" + prefix + ":[0-9a-f]{64}$"}

defs['window'] = obj(activeFrom=utc, activeUntil=nullable(utc), sequenceFirst=nullable(positive_u64), sequenceLast=nullable(positive_u64), complete=boolean)
defs['window']['allOf'] = [{"if": {"properties": {"complete": {"const": True}}}, "then": {"properties": {"activeUntil": utc}}}]
defs['backend'] = obj(id=hashed('backend'), name=text, version=text, buildId=hash256, policyId={"const": "analyzer-observe-only-1"}, hostArchitecture={"const": "x64"}, targetArchitectures=array(enum('x64', 'x86'), uniqueItems=True), agentBuildHash=hash256)
defs['target'] = obj(processId=process_id, pid=pid, creationTimeTicks=positive_u64, processPath=text, runtimeArchitecture=enum('x64', 'x86'), processEvidenceId=hashed('r'), status=enum('recorded', 'partial', 'failed'), reasonCodes=strings)
defs['excluded'] = obj(processId=process_id, pid=pid, reasonCode=text)
defs['selection'] = obj(rootProcessId=nullable(process_id), scope=enum('root', 'existing-tree'), frozenAt=nullable(utc), targets=array(ref('target'), maxItems=16), excluded=array(ref('excluded'), maxItems=128), childPropagation={"const": "disabled"})
defs['limits'] = obj(durationMs=integer(30000, 1), maxEvents=integer(20000, 1), maxRawBytes={"const": 16777216}, maxTraceBytes={"const": 50331648}, maxProcesses={"const": 16}, prepareTimeoutMs={"const": 10000}, cleanupTimeoutMs={"const": 3000})
defs['forwarder'] = obj(module=text, symbol=text, forwarderTarget=text)
defs['binding'] = obj(bindingId=hashed('tb'), processId=process_id, processEvidenceId=hashed('r'), api=nullable(text), apiCandidates=strings, apiModule=nullable(text), exportModule=nullable(text), exportModulePath=nullable(text), implementationModule=nullable(text), implementationModulePath=nullable(text), address=nullable(address), generation=integer(), resolution=enum('export_address', 'forwarder_resolved', 'resolved_address_chain_unknown', 'unresolved'), forwarderChain=array(ref('forwarder'), maxItems=8), status=enum('active_window', 'partial', 'unavailable', 'failed'), reasonCodes=strings, windows=array(ref('window')))
defs['reliability'] = obj(observation={"const": "direct_entry"}, identity={"const": "verified"}, caller=enum('matched', 'unknown', 'failed'), count={"const": "exact_record"})
defs['provenance'] = obj(backendDescriptorId=hashed('backend'), agentBuildHash=hash256, traceSpecVersion={"const": "V03-S1.2"}, processEvidenceId=hashed('r'), bindingId=hashed('tb'))
defs['event'] = obj(eventId={"type": "string", "pattern": "^te:[0-9a-f-]{36}:p:[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*$"}, sessionId=session_id, observedAt=utc, receivedAt=utc, sequence=positive_u64, pid=pid, tid=pid, processId=process_id, creationTimeTicks=positive_u64, processPath=text, processEvidenceId=hashed('r'), runtimeArchitecture=enum('x64', 'x86'), bindingId=hashed('tb'), api=nullable(text), apiCandidates=strings, apiModule=nullable(text), implementationModule=nullable(text), implementationModulePath=nullable(text), callerAddress=nullable(address), callerModule=nullable(text), callerModulePath=nullable(text), callerRva=nullable(address), callerGeneration=nullable(integer()), callerStatus=enum('matched', 'unknown', 'failed'), callerReason=nullable(text), timezoneContext=enum('system_default_requested', 'explicit_argument', 'not_applicable', 'unknown'), eventKind={"const": "api_call_entry"}, source={"const": "trace"}, method={"const": "function_entry_interception"}, count={"const": 1}, registry={"type": "null"}, reliability=ref('reliability'), provenance=ref('provenance'))
defs['aggregate'] = obj(aggregateId=hashed('ta'), sessionId=session_id, processId=process_id, tid=pid, bindingId=hashed('tb'), api=nullable(text), apiCandidates=strings, callerAddress=nullable(address), callerModulePath=nullable(text), callerGeneration=nullable(integer()), callerStatus=enum('matched', 'unknown', 'failed'), timezoneContext=enum('system_default_requested', 'explicit_argument', 'not_applicable', 'unknown'), eventIds=array(text, minItems=1, maxItems=20000, uniqueItems=True), count=integer(20000, 1), countMeaning={"const": "retained_entry_events"}, firstObservedAt=utc, lastObservedAt=utc, coverageStatus=enum('complete', 'partial', 'unknown'), evidenceId=hashed('t'))
defs['traceEvidence'] = obj(id=hashed('t'), source={"const": "trace"}, kind={"const": "api_entry_observed"}, method={"const": "function_entry_interception"}, subject=obj(processId=process_id, pid=pid, tid=pid, bindingId=hashed('tb')), observation=obj(sessionId=session_id, firstObservedAt=utc, lastObservedAt=utc), value=obj(aggregateId=hashed('ta'), eventIds=array(text, minItems=1, uniqueItems=True), count=integer(20000, 1), api=nullable(text), apiCandidates=strings, timezoneContext=enum('system_default_requested', 'explicit_argument', 'not_applicable', 'unknown'), callerStatus=enum('matched', 'unknown', 'failed')), meaning={"const": "api_entry_observed_in_window"}, provenance=obj(backendDescriptorId=hashed('backend'), processEvidenceId=hashed('r')))
defs['traceDiagnostic'] = obj(code=text, severity=enum('info', 'warning', 'error'), stage=enum('prepare', 'attach', 'identity', 'hook', 'collect', 'transport', 'stop', 'export'), message={"type": "string", "maxLength": 2048}, nativeError=nullable(integer(4294967295)), processId=nullable(process_id), bindingId=nullable(hashed('tb')))
defs['finding'] = obj(processId=process_id, api=nullable(text), apiCandidates=strings, status=enum('observed', 'not_observed_in_window', 'unavailable', 'partial', 'failed', 'unknown'), coverageStatus=enum('complete', 'partial', 'unknown'), traceEvidenceIds=array(hashed('t'), uniqueItems=True), staticEvidenceIds=array(hashed('s'), uniqueItems=True), runtimeEvidenceIds=array(hashed('r'), uniqueItems=True), correlationKind=enum('exact_symbol_and_binding_alias', 'name_only', 'none'), limitations=strings)
defs['trace'] = obj(specVersion={"const": "V03-S1.2"}, profile={"const": "tz-core-1"}, status=enum('complete', 'partial', 'failed'), sessionId=nullable(session_id), startedAt=nullable(utc), completedAt=nullable(utc), backend=nullable(ref('backend')), selection=ref('selection'), limits=ref('limits'), recordingStartedAt=nullable(utc), recordingEndedAt=nullable(utc), bindings=array(ref('binding'), maxItems=1024), events=array(ref('event'), maxItems=20000), aggregates=array(ref('aggregate'), maxItems=20000), loss=obj(retainedEvents=integer(20000), droppedKnown=nullable(integer()), lossUnknown=boolean, internalSuppressed=integer(), stoppedByBudget=boolean, reasons=strings), cleanup=obj(status=enum('not_run', 'complete', 'unconfirmed'), processIds=array(process_id, uniqueItems=True), diagnosticCodes=strings), diagnostics=array(ref('traceDiagnostic')), limitations=strings)
# Existing static/runtime value objects retain their original type branches.
# Their stable IDs, tree/fact linkage and immutability are validated by C++/PS.
defs['staticEvidence'] = obj(id=hashed('s'), source={"const": "static"}, category=enum('framework', 'timezone', 'import', 'metadata'), key=text, value={}, confidence={"type": "number", "minimum": 0, "maximum": 1}, detail={"type": "string"}, method=enum('pe_header', 'pe_import', 'directory_metadata', 'version_resource'), artifact=text, locator=text)
defs['runtimeEvidence'] = obj(id=hashed('r'), source={"const": "runtime"}, kind=enum('process_presence', 'module_presence'), method={"const": "toolhelp_snapshot"}, subject=obj(pid=pid, processId=process_id, modulePath=nullable(text)), observation=obj(sessionId=text, cycle=integer(19), observedAt=utc), value={"type": "object"}, meaning={"const": "snapshot_presence_only"})
application = obj(requestedPath={"type": "string"}, path=nullable(text), name=nullable(text), sha256=nullable(hash256), fileVersion=nullable(text), productName=nullable(text), companyName=nullable(text), architecture=enum('x86', 'x64', 'arm64', 'arm64ec', 'arm64x', 'unknown'), runtimeArchitecture=enum('x86', 'x64', 'arm64', 'arm64ec', 'arm64x', 'unknown'), fileSize=nullable(integer()), lastWriteTime=nullable(utc), identityStatus=enum('checked', 'changed', 'unavailable'), metadataProvenance=nullable(text), metadataLanguage=nullable(text))
stage_status = enum('complete', 'partial', 'failed', 'not_applicable', 'not_supported', 'not_run')
stages = obj(fileIdentity=stage_status, peHeaders=stage_status, imports=stage_status, versionMetadata=stage_status, directorySignatures=stage_status, runtimeObservation=stage_status, trace=enum('complete', 'partial', 'failed', 'not_run'))
runtime = obj(backend={"const": "toolhelp_snapshot"}, status=enum('not_run', 'complete', 'partial', 'failed'), sessionId=nullable(text), startedAt=nullable(utc), completedAt=nullable(utc), selection=nullable(obj(pid=nullable(pid), exe=nullable(text))), cycles=array({"type": "object"}, maxItems=20), processes=array({"type": "object"}), modules=array({"type": "object"}), events=array({"type": "object"}), comparisons=array({"type": "object"}), limitations=strings)
schema = obj(schemaVersion={"const": 1}, schemaRevision={"const": 4}, analyzerVersion={"const": "0.3.0"}, rulesetVersion={"const": "0.1-r2"}, application=application, capabilities=obj(staticAnalysis={"const": True}, runtimeAnalysis={"const": True}, apiTrace={"const": True}, registryTrace={"const": False}), analysis=obj(mode=enum('runtime_trace', 'static_runtime_trace'), status=enum('complete', 'partial', 'failed'), startedAt=utc, durationMs=integer(), stageStatus=stages), framework={"type": "object"}, processModel=obj(type={"const": "unknown"}), timezoneSources=obj(**{key: enum('unknown', 'possible') for key in ('win32Api', 'registry', 'icu', 'java', 'node')}), timezoneSourceEvidence=obj(**{key: array(hashed('s'), uniqueItems=True) for key in ('win32Api', 'registry', 'icu', 'java', 'node')}), recommendedAdapters={"const": []}, evidence=array({"oneOf": [ref('staticEvidence'), ref('runtimeEvidence'), ref('traceEvidence')]}), staticAnalysis={"type": "object"}, diagnostics=array({"type": "object"}), limitations=strings, runtimeObservation=runtime, staticBaseline=nullable({"type": "object"}), trace=ref('trace'), traceFindings=array(ref('finding')), limitationScopes=array(obj(code=text, scope=enum('static', 'runtime', 'trace', 'report'))))
schema.update({"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:analyzer:report:revision4", "$defs": defs,
               "$comment": "V03-S1.2 revision4; approved REQUIRED UTC|null activeUntil. Schema checks shape only: C++ checks exact uint64/UTF8-byte budgets, hashes, references, existing model closing facts and preserved prior content. No historical acceptance order can be inferred from final JSON alone."})
(root / 'tests/data/trace_report.schema.json').write_text(json.dumps(schema, indent=2) + '\n', encoding='utf-8')
