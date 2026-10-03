"""Fixed fixture preflight negatives; production output files remain untouched."""
import copy
import json
from pathlib import Path
import sys
from unittest.mock import patch
import ProvisionN9Fixtures as fixed

root = fixed.run_root(sys.argv[1])
out = fixed.ROOT/'artifacts/v0.3/n9-20261003'/sys.argv[2]
out.mkdir(parents=True, exist_ok=False)
manifest_path = root/'fixture-provision-manifest.json'
original = json.loads(manifest_path.read_text())
hashes = {row['destinationPath']: fixed.digest(row['destinationPath']) for row in original['fixtures']}
rows = []

def rejection(label, change, message):
    candidate = copy.deepcopy(original)
    change(candidate)
    try:
        fixed.preflight(root, candidate)
    except (AssertionError, FileNotFoundError) as error:
        assert message in str(error), (label, str(error))
        rows.append({'case': label, 'expected': 'REJECT', 'actualReason': str(error), 'status': 'PASS', 'level': 'TEST_SEAM_MANIFEST_MUTATION'})
    else:
        raise AssertionError('Accepted invalid precondition ' + label)

try:
    assert fixed.preflight(root, original)['status'] == 'PASS'
    rows.append({'case': 'actual-eight-fixture-preflight', 'status': 'PASS', 'level': 'BINARY_VERSION_RESOURCE_SOURCE_INSPECTION'})
    reuse = fixed.provision(root, out/'reuse')
    assert reuse == original and fixed.digest(manifest_path) == fixed.digest(out/'reuse/manifest.json')
    rows.append({'case': 'idempotent-same-root-no-rebuild', 'status': 'PASS', 'level': 'ACTUAL_WORKFLOW_REUSE'})
    rejection('wrong-binary-hash', lambda m: m['fixtures'][0].update(binarySha256='0'*64), 'hash/PE mismatch')
    rejection('wrong-pe-machine', lambda m: m['fixtures'][0].update(peMachine=0x14c), 'architecture mismatch')
    rejection('unknown-source-kind', lambda m: m['fixtures'][0].update(sourceKind='backup_fallback'), 'provenance mismatch')
    rejection('wrong-source-sha', lambda m: m['fixtures'][0].update(sourceSha256='0'*64), 'provenance mismatch')
    rejection('missing-required-fixture-row', lambda m: m['fixtures'].pop(), '')
    rejection('wrong-version-resource-oracle', lambda m: next(r for r in m['fixtures'] if r['logicalName']=='fixed_metadata.exe').update(versionResourceFields={'fixedFileVersion':'9.9.9.9'}), 'Version resource mismatch')
    rejection('wrong-output-path', lambda m: m['fixtures'][0].update(destinationPath='C:/unknown/native_no_tz.exe'), 'layout missing/mismatch')
    actual_version = fixed.version_fields
    def bad_version(path):
        v = actual_version(path)
        if Path(path).name == 'fixed_metadata.exe':
            v = dict(v, fixedFileVersion='9.9.9.9')
        return v
    with patch.object(fixed, 'version_fields', bad_version):
        rejection('wrong-version-query-result', lambda m: None, 'Version resource mismatch')
    first = Path(original['fixtures'][0]['destinationPath'])
    actual_exists = Path.is_file
    with patch.object(Path, 'is_file', lambda p: False if p == first else actual_exists(p)):
        rejection('missing-destination-file', lambda m: None, 'layout missing/mismatch')
    assert hashes == {row['destinationPath']: fixed.digest(row['destinationPath']) for row in original['fixtures']}
    result = {'status': 'PASS', 'cases': rows, 'assetBytesUnchanged': True, 'targetAttach': 'NOT_RUN',
              'manifestSHA256': fixed.digest(manifest_path), 'helperSHA256': fixed.digest(Path(fixed.__file__)),
              'testSHA256': fixed.digest(Path(__file__))}
except Exception as error:
    result = {'status': 'FAIL', 'cases': rows, 'error': repr(error), 'targetAttach': 'NOT_RUN'}
fixed.write_new(out/'result.json', result)
print(json.dumps({'status': result['status'], 'cases': len(rows), 'evidence': str(out)}))
sys.exit(0 if result['status']=='PASS' else 1)
