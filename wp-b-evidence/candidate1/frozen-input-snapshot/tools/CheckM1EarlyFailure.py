"""Real production prelaunch failure; no target creation or runtime descriptor."""
import pathlib,json,subprocess,hashlib,shutil
root=pathlib.Path(__file__).resolve().parent.parent
b=root/'build/m1-candidate1/Release'
d=root/'wp-b-evidence/candidate1/prelaunch-missing-dll'
assert not d.exists();d.mkdir()
exe=d/'analyzer.exe';shutil.copyfile(b/'analyzer.exe',exe)
assert hashlib.sha256(exe.read_bytes()).hexdigest()==hashlib.sha256((b/'analyzer.exe').read_bytes()).hexdigest()
assert not (d/'analyzer-m1-instrumentation.dll').exists()
cmd=[str(exe),'run','--exe',str(b/'m1_oracle_fixture.exe'),'--end-target','--json','--output',str(d/'report.json'),'--verbose']
p=subprocess.run(cmd,capture_output=True,timeout=15)
(d/'stdout.json').write_bytes(p.stdout);(d/'stderr.jsonl').write_bytes(p.stderr)
assert p.returncode==5,(p.returncode,p.stderr)
report=json.loads(p.stdout);assert report==json.loads((d/'report.json').read_text())
obs=report['behavioralObservation']
assert obs['status']=='unavailable'
assert all(obs[k] is None for k in ['session','backend','process','window','loss'])
assert obs['events']==obs['findings']==[]
assert obs['cleanup']=={'status':'not_run','targetExited':False,'resourcesReleased':False}
assert report['analysis']['exitCode']==5 and report['analysis']['exitFacts']['internal'] is True
assert report['analysis']['status']=='partial'
row=report['capabilityResults'][8]
assert row['requested'] is True and row['status']=='UNAVAILABLE' and row['origin']=='NONE' and row['evidenceProduced']==0
assert not any(x['source']=='trace'for x in report['evidence'])
progress=[json.loads(x)for x in p.stderr.decode().splitlines()]
assert next(x for x in progress if x.get('phase')=='failure')['code']=='M1_ASSET_MISSING'
assert next(x for x in progress if x.get('phase')=='prelaunch_cleanup')['collectionEstablished'] is False
assert not any(x.get('phase')in ['launch','resumed','ready','open','close','root_exit']for x in progress)
v=subprocess.run([str(b/'trace_report_validate.exe'),str(d/'report.json')],capture_output=True,text=True,timeout=5)
assert v.returncode==0,(v.stdout,v.stderr)
result={'kind':'PRODUCTION_PRELAUNCH_FAILURE_NOT_RUNTIME_ACCEPTANCE','status':'PASS','targetLaunches':0,'descriptorsInvented':False,'exit':p.returncode,'validatorExit':v.returncode,'validator':v.stdout,'reportSha256':hashlib.sha256((d/'report.json').read_bytes()).hexdigest(),'argv':cmd}
(d/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
