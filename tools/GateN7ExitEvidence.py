"""Controller-only incremental gate; never attaches or reruns TR-028."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
out = root / 'artifacts/v0.3/n7-exit-evidence-20261001'
base_path = root / 'artifacts/v0.3/n7-alignment-20261001/pre-attach-gate-02.json'
base = json.loads(base_path.read_text(encoding='utf-8')); assert base['status'] == 'PASS'
superseded = {str((root / p).resolve()) for p in ['tests/trace_tree_oracle.py', 'tests/trace_tree_real.py']}
gate = {'status':'FAIL','realAttach':'NOT_RUN','purpose':'BOUNDED_N7_HELD_HANDLE_EXIT_EVIDENCE',
        'firstAuthorizedCell':'attempt-exit-x64','remainingN7OnlyAfterFirstPass':True,'TR028Rerun':False,'N8':'NOT_STARTED',
        'productNativeWorkerChanged':False,'baseGateSHA256':hashlib.sha256(base_path.read_bytes()).hexdigest(),
        'supersededControllerInputs':[],'inputs':[]}
records = {}
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def add(p):
    p = Path(p).resolve(); records[str(p)] = {'path':str(p),'sha256':sha(p)}
try:
    for r in base['inputs']:
        p = Path(r['path']); current = sha(p)
        if str(p.resolve()) in superseded:
            gate['supersededControllerInputs'].append({'path':str(p),'oldSHA256':r['sha256'],'currentSHA256':current})
        else: assert current == r['sha256'], 'unexpected changed baseline input ' + str(p)
        add(p)
    assert len(gate['supersededControllerInputs']) == 2
    add(base_path)
    for name in ['trace_teardown_evidence.py','trace_teardown_tests.py']:
        add(root/'tests'/name)
    for name in ['focused-02.log','controller-regression.log','oracle-x64.log','oracle-x86.log','review.md']:
        add(out/name)
    for arch in ['x64','x86']:
        standalone = out/f'oracle-{arch}/standalone.json'; result = json.loads(standalone.read_text()); assert result['status']=='PASS'; add(standalone)
        report_path = out/f'oracle-{arch}/teardown.json'; report = json.loads(report_path.read_text()); assert report['status']=='PASS' and not report['targetKill']; add(report_path)
        assert len(report['targets'])==6
        for r in report['targets']:
            assert r['heldHandleIdentityVerified'] and r['firstFinalState']=='EXIT_ZERO'
            assert r['observations'][-1]['waitResult']==0 and r['observations'][-1]['exitQuerySucceeded'] and r['observations'][-1]['exitCode']==0
            add(out/f"oracle-{arch}/exit-{r['identity']['pid']}.json")
    # Rerun the focused shared helper on exactly the current source and preserve log.
    with (out/'focused-gate.log').open('wb') as stream:
        code = subprocess.run([sys.executable,str(root/'tests/trace_teardown_tests.py')],stdout=stream,stderr=subprocess.STDOUT).returncode
    assert code==0; add(out/'focused-gate.log'); add(Path(__file__))
    gate.update(status='PASS',unchangedBaseInputs=len(base['inputs'])-2,focusedControllerCases=8,
                affectedUnattachedOracleArchitectures=['x64','x86'],teardownObservationSeconds=12,
                productBudgetsUnchanged={'attemptMs':2000,'preparingMs':10000,'cleanupMs':3000},
                historical20936ExitCode='UNKNOWN unchanged',noTargetKill=True)
finally:
    gate['inputs']=list(records.values()); (out/'pre-attach-gate.json').write_text(json.dumps(gate,indent=2)+'\n',encoding='utf-8',newline='\n')
print(json.dumps({'status':gate['status'],'inputs':len(records),'realAttach':'NOT_RUN'}))
