"""Single-process RUNTIME-UNIT orchestration; strict assertions remain in C++."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('evidence', type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
binary = args.binary.resolve()
output = args.evidence.resolve() / (
    datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + uuid.uuid4().hex)
command = [sys.executable, str(root / 'tools/DiagnoseRuntimeUnit.py'), str(binary),
           str(output), '--creation', 'detached', '--cwd', str(binary.parent),
           '--expected-hash', hashlib.sha256(binary.read_bytes()).hexdigest()]
driver = subprocess.run(command)
status = {'kind': 'CURRENT_RUNTIME_UNIT_CLOSURE', 'status': 'FAIL',
          'launch': 'DETACHED_PROCESS', 'command': command,
          'historicalRegression07': 'FAIL_RETAINED',
          'rootCauseHistoricalPartial': 'UNKNOWN', 'targetAttach': 'NOT_RUN',
          'runnerSHA256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
try:
    if driver.returncode != 0:
        raise RuntimeError(f'Diagnostic persistence driver exit {driver.returncode}')
    record = json.loads((output / 'run-01/result.json').read_text())
    rows = [json.loads(line) for line in (output / 'run-01/observer-raw.jsonl').read_text().splitlines()]
    end = [row for row in rows if row['kind'] == 'TEST_RUN_END']
    results = [row for row in rows if row['kind'] == 'ACTUAL_OBSERVER_RESULT']
    failed = [row for row in rows if row['kind'] == 'ASSERTION_FAIL']
    status['unexpectedPartial'] = any('complete' in row['expression'] for row in failed)
    status['observerResults'] = len(results)
    status['assertionFailures'] = failed
    status['binarySHA256'] = record['binarySHA256']
    if record['assertionResult'] != 'PASS' or record.get('runnerError'):
        raise RuntimeError('Strict RUNTIME-UNIT assertion/driver failure; evidence retained')
    if record['waitResult'] != 0 or record['exitQuery'] != {'succeeded': True, 'exitCode': 0, 'error': None}:
        raise RuntimeError('Held-handle natural exit not confirmed')
    if len(end) != 1 or end[0]['failedCases'] or end[0]['failedAsserts'] or not results:
        raise RuntimeError('Incomplete/failed diagnostic test run')
    if any(row.get('sinkFailed', False) for row in rows):
        raise RuntimeError('Diagnostic sink failure')
    for row in results:
        if row['diagnostics'] != row['observerJSON']['diagnostics'] or not isinstance(row['apiCallsAndRetries'], list):
            raise RuntimeError('Incomplete Observer/API persistence')
    status['status'] = 'PASS'
except Exception as error:
    status['error'] = repr(error)
finally:
    output.mkdir(parents=True, exist_ok=True)
    (output / 'closure.json').write_text(json.dumps(status, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': status['status'], 'evidence': str(output),
                      'unexpectedPartial': status.get('unexpectedPartial')}), flush=True)
raise SystemExit(0 if status['status'] == 'PASS' else 1)
