"""No-target TEST_ONLY control milestones, never normalized notices or REAL_OS PASS."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from trace_n8_stop_handshake import RootStopHandshake, validate_terminal
from trace_teardown_evidence import error_fact
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('controller',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    tests=Path(__file__).resolve().parent;root=tests.parent
    result={'kind':'N8_TEST_ONLY_STOP_HANDSHAKE_FOCUSED','status':'FAIL','targetAttach':'NOT_RUN',
            'sourceLevel':'TEST_SEAM control milestones plus actual controller private control pipe; no normalized notices injected',
            'cases':[],'inputs':[{'path':str(path.resolve()),'sha256':sha(path)} for path in
                     (Path(__file__),tests/'trace_n8_stop_handshake.py',tests/'trace_n8_exit_real.py',tests/'trace_n8_controller.cpp',a.controller)]}
    def case(name,operation):
        row={'name':name,'status':'FAIL'};result['cases'].append(row);operation(row);row['status']='PASS'
    def initial():
        h=RootStopHandshake();h.command('prepare');h.observe({'kind':'stopRequested','reason':'parent_exit'});return h
    def rejection(operation):
        try:operation()
        except AssertionError:return
        raise AssertionError('invalid control accepted')
    try:
        old=subprocess.check_output(['git','show','d5f0a3c:tests/trace_n8_exit_real.py'],cwd=root)
        (out/'old-oracle-source.py.txt').write_bytes(old)
        assert b"if a.case=='root-before-prepare':\r\n            assert stage['kind']=='detached'" in old or b"if a.case=='root-before-prepare':\n            assert stage['kind']=='detached'" in old
        result['oldOracleSHA256']=hashlib.sha256(old).hexdigest()
        native=subprocess.run([str(a.controller.resolve()),'--self-test'],capture_output=True,text=True,timeout=15)
        (out/'controller-self-test.log').write_text(native.stdout+native.stderr,encoding='utf-8')
        assert native.returncode==0
        native_result=json.loads(native.stdout);proof=native_result['preparationHandshake']
        assert native_result['targetAttach']=='NOT_RUN' and native_result['limitsUnchanged']
        assert proof['oldStopping']=='FAIL_EXPECTED' and proof['newStopping']=='PASS'
        assert all(proof[key] for key in ('noRecordAfterStop','closedNonRevival','unconfirmedTerminal','rootReasonPreserved','requiredCommandFailure','normalRecordProtocolUnchanged'))
        result['sharedControllerProof']=native_result

        def old_new(row):
            old_failed=False
            try:assert {'kind':'prepared'}['kind']=='detached'
            except AssertionError:old_failed=True
            h=initial()
            assert h.observe({'kind':'prepared'})=='pending'
            assert h.observe({'kind':'detached'})=='terminal'
            assert old_failed and h.commands==['prepare'] and not h.report()['recordSent']
            row.update(old='FAIL_EXPECTED',new='PASS',handshake=h.report())
        case('A-old-fail-new-pass-stop-prepared-terminal',old_new)
        def no_prepared(row):
            h=initial();h.observe({'kind':'detached'});assert h.prepared_count==0;row['handshake']=h.report()
        case('B-stop-without-prepared-terminal',no_prepared)
        def no_record(row):
            h=initial();h.observe({'kind':'prepared'});rejection(lambda:h.command('record'));rejection(lambda:h.observe({'kind':'recording'}))
            assert h.commands==['prepare'];row['handshake']=h.report()
        case('C-prepared-after-stop-forbids-record',no_record)
        def late(row):
            h=initial();h.observe({'kind':'prepared'});h.observe({'kind':'prepared'});h.observe({'kind':'detached'})
            before=h.report();h.observe({'kind':'prepared'});h.observe({'kind':'stopRequested','reason':'parent_exit'})
            assert h.terminal==before['terminal'] and h.commands==before['commands'] and h.prepared_count==before['preparedCount']
            rejection(lambda:h.command('prepare'));row['handshake']=h.report()
        case('D-duplicate-late-prepared-non-revival',late)
        def missing(row):
            h=RootStopHandshake();h.observe({'kind':'stopRequested','reason':'parent_exit'})
            rejection(lambda:h.observe({'kind':'detached'}))
            assert proof['requiredCommandFailure'];row['actualPipeMissingCommandErrorVerified']=True
        case('E-required-control-missing-explicit-error',missing)
        def unconfirmed(row):
            # Validator input is a TEST_SEAM final snapshot, not a backend notice.
            snapshot={'snapshotIsFinal':True,'targets':[],'excluded':[{'pid':42,'reasonCode':'PROCESS_EXITED'}],
                      'cleanup':{'cleanupStatus':'unconfirmed','reasonCode':'CLEANUP_UNCONFIRMED'},
                      'workerExitCode':4,'driverFailure':{'code':'CLEANUP_UNCONFIRMED'},'workerObservation':{'exitCode':4}}
            row['validated']=validate_terminal(snapshot,42,1)
            h=initial();h.observe({'kind':'terminal'});assert h.terminal=='terminal'
            assert proof['unconfirmedTerminal']
        case('F-unconfirmed-legal-terminal-no-clean-fabrication',unconfirmed)
        def reason(row):
            snapshot={'snapshotIsFinal':True,'targets':[],'excluded':[{'pid':42,'reasonCode':'PROCESS_EXITED'}],
                      'cleanup':{'cleanupStatus':'complete'},'workerExitCode':0}
            row['validated']=validate_terminal(snapshot,42,0)
            snapshot['excluded'][0]['reasonCode']='BACKEND_UNAVAILABLE'
            rejection(lambda:validate_terminal(snapshot,42,0));assert proof['rootReasonPreserved']
        case('G-root-PROCESS_EXITED-immutable',reason)
        def child(row):
            assert proof['normalRecordProtocolUnchanged']
            # Normal/child-only settlement remains the actual controller record branch.
            row['sharedActualControllerNormalRecordBranch']='PASS'
            rejection(lambda:initial().observe({'kind':'stopRequested','reason':'cancelled'}))
        case('H-child-normal-record-unaffected',child)
        result['status']='PASS'
    except Exception as error:result['error']=error_fact(error)
    finally:(out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':result['status'],'cases':len(result['cases']),'error':result.get('error'),'targetAttach':'NOT_RUN'}))
    return 0 if result['status']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())

