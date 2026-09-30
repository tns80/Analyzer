"""Approved A: 144 predefined real cases, paired independent business oracle."""
import argparse
import json
from pathlib import Path
from trace_timezone_matrix import gate,run_case,sha,require
from trace_timezone_oracle import WIN32,UCRT,POINTER

def main():
    p=argparse.ArgumentParser();p.add_argument('build',type=Path);p.add_argument('evidence',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--small',action='store_true');a=p.parse_args();build=a.build.resolve();evidence=a.evidence.resolve();out=a.output.resolve();out.mkdir(exist_ok=True)
    gate_hash=gate(evidence);cases=[]
    prescribed=[(arch,api,n,ts,ctx) for arch in ['x64','x86'] for api in WIN32+UCRT for ctx in (['null','explicit'] if api in POINTER else ['null']) for n,ts in [(1,1),(7,1),(5,4)]]
    if a.small:prescribed=[(arch,api,1,1,'null') for arch in ['x64','x86'] for api in ['GetLocalTime','_localtime64']]
    summary={'kind':'REAL_OS','basis':'V03-S1.2 + N5-AMEND-A/B-20260930','scope':'A','status':'FAIL','expectedCases':len(prescribed),'gateHash':gate_hash,'cases':cases,'legacySystemUcrtLifecycle':'BLOCKED_NOT_PROVEN'}
    try:
        for arch,api,n,ts,ctx in prescribed:
            directory=out/f'{arch}-{api}-{n}x{ts}-{ctx}'
            if (directory/'result.json').exists():
                r=json.loads((directory/'result.json').read_text());require(r['status']=='PASS' and r['scope']=='A' and r['businessSemantics']=='PASS','Prior case did not pass')
                for key,binary in [('fixtureSha256',build/f'timezone-{arch}/Release/trace_timezone_fixture.exe'),('workerSha256',build/'worker/analyzer-trace-worker.exe'),('hostSha256',build/'host-03/trace-bringup-host.exe')]:require(r[key]==sha(binary),'Prior case binary drift')
            else:
                # Check the locked graph before each new attach; expectations above are independent.
                gate(evidence);r=run_case(build,evidence,directory,arch,api,n,ts,ctx,amended=True)
            cases.append({'architecture':arch,'api':api,'count':n,'threads':ts,'context':ctx,'status':r['status'],'businessSemantics':r['businessSemantics'],'evidence':str(directory/'result.json')})
            print(json.dumps({'progress':len(cases),'total':len(prescribed),'case':directory.name,'status':r['status']}),flush=True)
        summary['status']='PASS'
    finally:(out/f'{"small" if a.small else "full"}-result.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf-8')
    require(summary['status']=='PASS' and len(cases)==len(prescribed),'Full prescribed matrix not complete')

if __name__=='__main__':main()
