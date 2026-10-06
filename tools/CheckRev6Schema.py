"""Offline checker for the finite JSON Schema vocabulary used by this contract.
Not a product schema loader or a general-purpose JSON Schema implementation.
Unknown keywords fail closed; relationships use the C++ validator independently."""
import json,pathlib,re,sys
root=pathlib.Path(__file__).resolve().parents[1]
schema=json.loads((root/'schema/report-revision6.schema.json').read_bytes())
known={'$schema','$id','$ref','title','description','default','definitions','type','properties','required','additionalProperties','items','additionalItems','minItems','maxItems','uniqueItems','minLength','maxLength','pattern','minimum','maximum','enum','const','allOf','anyOf','oneOf','not','if','then','else'}
def meta(s):
 if isinstance(s,bool):return
 assert isinstance(s,dict)
 assert set(s)<=known,('Unsupported schema keyword',set(s)-known)
 for k in ['properties','definitions']:
  for v in s.get(k,{}).values():meta(v)
 for k in ['allOf','anyOf','oneOf']:
  for v in s.get(k,[]):meta(v)
 for k in ['not','if','then','else','additionalProperties','additionalItems']:
  if k in s:meta(s[k])
 if 'items'in s:
  if isinstance(s['items'],list):
   for v in s['items']:meta(v)
  else:meta(s['items'])
def equal(a,b):
 if isinstance(a,bool)or isinstance(b,bool):return type(a)is type(b)and a==b
 if a is None or b is None:return a is b
 if isinstance(a,dict)and isinstance(b,dict):return set(a)==set(b)and all(equal(a[k],b[k])for k in a)
 if isinstance(a,list)and isinstance(b,list):return len(a)==len(b)and all(equal(x,y)for x,y in zip(a,b))
 return a==b
def valid(s,x):
 if isinstance(s,bool):return s
 if '$ref'in s:
  v=schema
  assert s['$ref'].startswith('#/')
  for k in s['$ref'][2:].split('/'):v=v[k.replace('~1','/').replace('~0','~')]
  return valid(v,x)
 types={'object':isinstance(x,dict),'array':isinstance(x,list),'string':isinstance(x,str),'null':x is None,'boolean':isinstance(x,bool),'integer':isinstance(x,int)and not isinstance(x,bool),'number':isinstance(x,(int,float))and not isinstance(x,bool)}
 if 'type'in s and not any(types[t]for t in ([s['type']]if isinstance(s['type'],str)else s['type'])):return False
 if 'const'in s and not equal(x,s['const']):return False
 if 'enum'in s and not any(equal(x,v)for v in s['enum']):return False
 if isinstance(x,dict):
  if any(k not in x for k in s.get('required',[])):return False
  props=s.get('properties',{})
  for k,v in x.items():
   if k in props:
    if not valid(props[k],v):return False
   elif 'additionalProperties'in s and not valid(s['additionalProperties'],v):return False
 if isinstance(x,list):
  if len(x)<s.get('minItems',0)or len(x)>s.get('maxItems',float('inf')):return False
  if s.get('uniqueItems') and len({json.dumps(v,sort_keys=True)for v in x})!=len(x):return False
  if 'items'in s:
   items=s['items']
   for i,v in enumerate(x):
    a=items[i]if isinstance(items,list)and i<len(items)else s.get('additionalItems',True)if isinstance(items,list)else items
    if not valid(a,v):return False
 if isinstance(x,str):
  if len(x)<s.get('minLength',0)or len(x)>s.get('maxLength',float('inf')):return False
  if 'pattern'in s and re.search(s['pattern'],x)is None:return False
 if isinstance(x,(int,float))and not isinstance(x,bool):
  if x<s.get('minimum',float('-inf'))or x>s.get('maximum',float('inf')):return False
 if 'allOf'in s and not all(valid(v,x)for v in s['allOf']):return False
 if 'anyOf'in s and not any(valid(v,x)for v in s['anyOf']):return False
 if 'oneOf'in s and sum(valid(v,x)for v in s['oneOf'])!=1:return False
 if 'not'in s and valid(s['not'],x):return False
 if 'if'in s:
  branch='then'if valid(s['if'],x)else 'else'
  if branch in s and not valid(s[branch],x):return False
 return True
assert not valid({"const":False},0) and not valid({"const":True},1)
assert not valid({"enum":[False,True]},0)
meta(schema)
data=json.loads(pathlib.Path(sys.argv[1]).read_bytes());assert data['kind']=='OFFLINE_CONTRACT_CASES_NO_RUNTIME_EVIDENCE'
results=[];failure=False
for case in data['cases']:
 actual=valid(schema,case['report']);ok=actual==case['schemaValid'];failure|=not ok
 results.append({'name':case['name'],'expectedSchemaValid':case['schemaValid'],'actualSchemaValid':actual,'status':'PASS'if ok else 'FAIL'})
out={'status':'FAIL'if failure else 'PASS','method':'finite-vocabulary standard-library schema checker plus independent C++ relationship tests','schemaCases':len(results),'results':results,'runtimeAcceptance':'A01-A15 NOT_RUN'}
p=pathlib.Path(sys.argv[2]);p.write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:out[k]for k in ['status','schemaCases','method']}))
if failure:print(json.dumps([v for v in results if v['status']=='FAIL']))
sys.exit(1 if failure else 0)
