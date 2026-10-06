import pathlib,json,subprocess,hashlib
root=pathlib.Path(__file__).resolve().parents[1];old=pathlib.Path(r'C:\Users\a6044\Documents\ChatGPT\Analyzer-Handoff')
exe=root/'build/wp-a-rev6-02/Release/trace_report_validate.exe';folder=root/'wp-a-evidence/offline-validator-final';folder.mkdir(exist_ok=False)
cases=json.loads((root/'wp-a-evidence/synthetic-cases-final.json').read_bytes())['cases'];results=[]
def check(name,p,expected):
 r=subprocess.run([str(exe),str(p)],cwd=root,capture_output=True,text=True,encoding='utf-8')
 ok=(r.returncode==0)==expected
 results.append({'name':name,'input':str(p),'inputSha256':hashlib.sha256(p.read_bytes()).hexdigest(),'expectedValid':expected,'exitCode':r.returncode,'status':'PASS'if ok else 'FAIL','stdout':r.stdout,'stderr':r.stderr})
for i,c in enumerate(cases):
 p=folder/('%03d.synthetic-report.json'%i);p.write_text(json.dumps(c['report'],ensure_ascii=True)+'\n',encoding='utf-8');check(c['name'],p,c['relationshipValid'])
p=folder/'duplicate-key.synthetic-report.json';s=json.dumps(cases[0]['report']);s=s.replace('"schemaRevision": 6','"schemaRevision": 6, "schemaRevision": 6',1);p.write_text(s,encoding='utf-8');check('duplicate-key-parser',p,False)
p=folder/'unknown-revision.synthetic-report.json';s=cases[0]['report'].copy();s['schemaRevision']=99;p.write_text(json.dumps(s),encoding='utf-8');check('unknown-revision-dispatch',p,False)
check('historical-revision4-representative',old/'artifacts/v0.3/r2/wp04-targeted-new-rc-20261005-215407/scenes/E01/report.json',True)
check('historical-revision5-representative',old/'artifacts/v0.3/wp-d-final-20261006-042306/smoke/observe/report.json',True)
result={'kind':'OFFLINE_CONTRACT_VALIDATION_NOT_RUNTIME_ACCEPTANCE','status':'PASS'if all(x['status']=='PASS'for x in results)else 'FAIL','validatorSha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'cases':len(results),'results':results,'A01-A15':'NOT_RUN'}
(root/'wp-a-evidence/offline-validator-final-result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':result['status'],'cases':len(results),'runtimeAcceptance':'A01-A15 NOT_RUN'}))
raise SystemExit(0 if result['status']=='PASS'else 1)
