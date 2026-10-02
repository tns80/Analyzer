"""Small N8 owned target smoke after the exact COMPLETE pre-attach gate."""
import argparse
import json
from pathlib import Path
import trace_timezone_matrix as matrix
from trace_n8_fixture import HeldFixture

parser = argparse.ArgumentParser()
parser.add_argument('build', type=Path)
parser.add_argument('evidence', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--arch', choices=['x64', 'x86'], required=True)
args = parser.parse_args()
final = {'kind': 'N8_SMALL_OWNED_REAL_OS_SMOKE', 'status': 'FAIL', 'architecture': args.arch}
try:
    gate = json.loads((args.evidence / 'pre-attach-gate.json').read_text())
    assert gate['status'] == 'PASS' and gate['completeness'] == 'COMPLETE'
    final['gateSHA256'] = matrix.gate(args.evidence.resolve())
    matrix.Fixture = HeldFixture  # Same independent fixture/calls; adds OS evidence only.
    result = matrix.run_case(args.build.resolve(), args.evidence.resolve(), args.output.resolve(),
                             args.arch, 'GetLocalTime', amended=True)
    held = json.loads((args.output / 'oracle-held-exit.json').read_text())
    assert held['pid'] == result['ready']['pid'] and held['creationTimeTicks'] == result['ready']['creationTimeTicks']
    assert held['finalOwnedTargetState'] == 'EXIT_ZERO'
    assert 'targetCleanupError' not in result
    final.update(status='PASS', heldHandleExit='EXIT_ZERO', session=str(args.output / 'session/result.json'))
except Exception as error:
    final['error'] = repr(error)
finally:
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.with_name(args.output.name + '-final.json').write_text(json.dumps(final, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(final))
raise SystemExit(0 if final['status'] == 'PASS' else 1)
