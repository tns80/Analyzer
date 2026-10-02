"""N8 fixed exit oracle focused proof on unattached owned fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from trace_tree_oracle import Tree
from trace_teardown_evidence import error_fact
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('build',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    result={'kind':'N8_EXIT_ORACLE_UNATTACHED_FOCUSED','status':'FAIL','targetAttach':'NOT_RUN','cases':[],'inputs':[]}
    def add(path):result['inputs'].append({'path':str(path.resolve()),'sha256':sha(path)})
    try:
        tests=Path(__file__).resolve().parent
        for name in ('trace_n8_exit_real.py','trace_n8_exit_tests.py','trace_n8_stop_handshake.py','trace_tree_oracle.py','trace_teardown_evidence.py','trace_n8_oracle_io.py','trace_tree_fixture.cpp'):
            path=tests/name; add(path)
            if path.suffix=='.py': compile(path.read_text(encoding='utf-8-sig'),str(path),'exec')
        for arch in ('x64','x86'):
            binary=(a.build/f'tree-{arch}/Release/trace_tree_fixture.exe').resolve()
            add(binary);add(binary.with_name('trace_tree_child.exe'))
            row={'name':'root-natural-exit-children-survive-'+arch,'status':'FAIL'};result['cases'].append(row)
            tree=Tree(binary,out/arch);root=tree.root['pid'];row['identities']=list(tree.nodes.values())
            try:
                row['rootReply']=tree.command(root,'q');row['rootHeldExit']=tree.wait_exit(root)
                survivors=[pid for pid in tree.nodes if pid!=root]
                row['survivors']=[]
                for pid in survivors:
                    call=tree.command(pid,'g 1');heartbeat=tree.command(pid,'h')
                    assert call['actualCalls']==1 and call['lastError']==0x5a123456 and call['year']>=2020 and heartbeat['value']>0
                    row['survivors'].append({'pid':pid,'call':call,'heartbeat':heartbeat})
            finally:row['teardown']=tree.finish()
            assert row['teardown']['status']=='PASS' and row['rootHeldExit']['finalOwnedTargetState']=='EXIT_ZERO'
            row['status']='PASS'
        log=out/'rejected-case.log'
        command=[sys.executable,str(tests/'trace_n8_exit_real.py'),'unused','unused','unused','unused','--arch','x64','--case','arbitrary-attach']
        check=subprocess.run(command,capture_output=True,text=True,timeout=15)
        log.write_text(check.stdout+check.stderr,encoding='utf-8')
        assert check.returncode==2 and 'invalid choice' in check.stderr
        result['cases'].append({'name':'fixed-case-only-argument-rejection','status':'PASS','exitCode':check.returncode})
        result['status']='PASS'
    except Exception as error:result['error']=error_fact(error)
    finally:(out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':result['status'],'cases':len(result['cases']),'error':result.get('error')}))
    return 0 if result['status']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())

