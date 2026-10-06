# Continuation-only extraction of the previously inline hash-mismatch input preparation.
# The historical full inline checker was not a filesystem script; no old cases are invoked.
import pathlib,json,copy,hashlib,sys
r=pathlib.Path(__file__).resolve().parent.parent
out=r/'wp-d-evidence/resume2/hash-mismatch.json'
assert not out.exists(),'NO INPUT RETRY'
source=r/'wp-c-evidence/final-candidate/session-01/report.json'
x=copy.deepcopy(json.loads(source.read_text(encoding='utf-8')))
next(f for f in x['evidence'] if f.get("kind")=='api_entry_observed')['meaning']='altered-without-rehash'
original=json.loads(source.read_text(encoding='utf-8'))
differences=[]
for i,(a,b) in enumerate(zip(original['evidence'],x['evidence'])):
 for key in set(a)|set(b):
  if a.get(key)!=b.get(key):differences.append({'index':i,'key':key,'before':a.get(key),'after':b.get(key)})
assert len(differences)==1 and differences[0]['key']=='meaning'
assert len(original['evidence'])==len(x['evidence'])
assert original['behavioralObservation']==x['behavioralObservation']
out.write_text(json.dumps(x,ensure_ascii=False,separators=(',',':'))+'\n',encoding='utf-8')
print(json.dumps({'prepared':str(out),'differences':differences,'storedIdsPreserved':True,'sourceSha256':hashlib.sha256(source.read_bytes()).hexdigest()},ensure_ascii=True))
