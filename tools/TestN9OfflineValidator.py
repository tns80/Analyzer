"""Offline A-E and malformed report tests; never starts a trace backend."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
build_id, focused_id, run_id = sys.argv[1:4]
out = root / 'artifacts/v0.3/n9-20261003' / run_id
out.mkdir(parents=True, exist_ok=False)
binary = root / 'build/v0.3/n9-20261003' / build_id / 'Release/trace_report_validate.exe'
build_manifest = json.loads((root / 'artifacts/v0.3/n9-20261003' / build_id / 'result.json').read_text())
binary = Path(build_manifest['buildDirectory']) / 'Release/trace_report_validate.exe'
source = root / 'artifacts/v0.3/n9-20261003' / focused_id / 'producer/model-report.json'
base = json.loads(source.read_text())
schema = root / 'tests/data/trace_report.schema.json'
ps = root / 'tools/ValidateV03Reports.ps1'

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

result = {'kind': 'N9_OFFLINE_VALIDATOR', 'status': 'IN_PROGRESS', 'level': 'TEST_SEAM_SCHEMA_CPP_POWERSHELL',
          'targetAttach': 'NOT_RUN', 'cases': [], 'inputs': [{'path': str(p), 'sha256': digest(p)} for p in (Path(__file__), binary, source, schema, ps)]}

def save():
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

def partial(r, unknown):
    r['trace']['status'] = r['analysis']['status'] = r['analysis']['stageStatus']['trace'] = 'partial'
    r['trace']['selection']['targets'][0]['status'] = 'partial'
    r['trace']['bindings'][0]['status'] = 'partial'
    w = r['trace']['bindings'][0]['windows'][0]
    w['complete'] = False
    if unknown:
        w['activeUntil'] = w['sequenceFirst'] = w['sequenceLast'] = None
    for a in r['trace']['aggregates']:
        a['coverageStatus'] = 'partial'
    for f in r['traceFindings']:
        f['coverageStatus'] = 'partial'
    return r

cases = [('A-real-utc-true', copy.deepcopy(base), True),
         ('B-null-false', partial(copy.deepcopy(base), True), True),
         ('E-real-utc-false', partial(copy.deepcopy(base), False), True)]
bad = partial(copy.deepcopy(base), True)
bad['trace']['bindings'][0]['windows'][0]['complete'] = True
cases.append(('C-null-true', bad, False))
bad = copy.deepcopy(base)
del bad['trace']['bindings'][0]['windows'][0]['activeUntil']
cases.append(('D-missing-until', bad, False))
for label, value in [('empty', ''), ('unknown', 'unknown'), ('bad-date', '2026-02-29T00:00:00Z'), ('non-utc', '2026-10-03T00:00:00+08:00')]:
    bad = copy.deepcopy(base)
    bad['trace']['bindings'][0]['windows'][0]['activeUntil'] = value
    cases.append(('until-' + label, bad, False))
for label in ('duplicate-event', 'duplicate-evidence', 'float-ticks', 'registry', 'private-notice', 'selected', 'cross-session', 'wrong-evidence-hash'):
    bad = copy.deepcopy(base)
    if label == 'duplicate-event':
        bad['trace']['events'].append(copy.deepcopy(bad['trace']['events'][0]))
    if label == 'duplicate-evidence':
        bad['evidence'].append(copy.deepcopy(bad['evidence'][0]))
    if label == 'float-ticks':
        bad['trace']['selection']['targets'][0]['creationTimeTicks'] = 1.0
    if label == 'registry':
        bad['trace']['events'][0]['eventKind'] = 'registry_read'
    if label == 'private-notice':
        bad['trace']['bindingRegistered'] = {'fake': True}
    if label == 'selected':
        bad['trace']['selection']['targets'][0]['status'] = 'selected'
    if label == 'cross-session':
        bad['trace']['events'][0]['sessionId'] = 'trace:00000000-0000-0000-0000-000000000000'
    if label == 'wrong-evidence-hash':
        bad['evidence'][-1]['id'] = 't:' + '0' * 64
    cases.append((label, bad, False))
try:
    for label, report, accepted in cases:
        path = out / (label + '.json')
        path.write_text(json.dumps(report, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
        row = {'id': label, 'expected': 'ACCEPT' if accepted else 'REJECT', 'reportSHA256': digest(path)}
        result['cases'].append(row)
        for tool, command in [('cpp', [str(binary), str(path)]),
                              ('powershell', ['pwsh', '-NoProfile', '-File', str(ps), '-Reports', str(path), '-NativeValidator', str(binary)])]:
            completed = subprocess.run(command, cwd=root, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=30)
            (out / (label + '-' + tool + '.stdout')).write_bytes(completed.stdout)
            (out / (label + '-' + tool + '.stderr')).write_bytes(completed.stderr)
            row[tool] = {'command': command, 'exitCode': completed.returncode}
            save()
            assert (completed.returncode == 0) == accepted, (label, tool, completed.stderr.decode('utf-8', errors='replace'))
        row['status'] = 'PASS'
        save()
    duplicate = out / 'duplicate-key.json'
    raw = json.dumps(base, ensure_ascii=False, separators=(',', ':'))
    duplicate.write_text(raw.replace('"schemaRevision":4', '"schemaRevision":4,"schemaRevision":4', 1), encoding='utf-8')
    completed = subprocess.run([str(binary), str(duplicate)], cwd=root, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    (out / 'duplicate-key.stderr').write_bytes(completed.stderr)
    assert completed.returncode == 1
    result['cases'].append({'id': 'duplicate-object-key', 'expected': 'REJECT', 'status': 'PASS', 'exitCode': completed.returncode, 'reportSHA256': digest(duplicate)})
    result['status'] = 'PASS'
except Exception as error:
    result['status'] = 'FAIL'
    result['error'] = repr(error)
finally:
    save()
print(json.dumps({'status': result['status'], 'cases': len(result['cases']), 'evidence': str(out)}))
sys.exit(0 if result['status'] == 'PASS' else 1)
