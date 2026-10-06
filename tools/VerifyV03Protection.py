import pathlib,os,hashlib,json,subprocess
new=pathlib.Path(__file__).resolve().parents[1];old=pathlib.Path(r'C:\Users\a6044\Documents\ChatGPT\Analyzer-Handoff')
before=json.loads((new/'wp-a-evidence/original-v03-before.json').read_bytes());after=[];pending=[old];n=0
def sha(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  for b in iter(lambda:f.read(4*1024*1024),b''):h.update(b)
 return h.hexdigest()
while pending:
 base=pending.pop()
 for e in os.scandir(base):
  p=pathlib.Path(e.path);s=e.stat(follow_symlinks=False);rel=p.relative_to(old).as_posix()
  if getattr(s,'st_file_attributes',0)&0x400:after.append({'path':rel,'kind':'reparse','target':os.readlink(p),'mtimeNs':s.st_mtime_ns});continue
  if e.is_dir(follow_symlinks=False):pending.append(p);continue
  if not e.is_file(follow_symlinks=False):raise RuntimeError('Unverifiable entry: '+rel)
  digest=sha(p);later=p.stat();assert (s.st_size,s.st_mtime_ns)==(later.st_size,later.st_mtime_ns),('changed during verification',rel)
  after.append({'path':rel,'kind':'file','bytes':s.st_size,'mtimeNs':s.st_mtime_ns,'sha256':digest});n+=1
  if n%10000==0:print('Post-protection read-only hashing:',n,flush=True)
after.sort(key=lambda x:x['path']);a={x['path']:x for x in before['entries']};b={x['path']:x for x in after}
changed=[p for p in sorted(set(a)|set(b))if a.get(p)!=b.get(p)]
env=dict(os.environ,GIT_OPTIONAL_LOCKS='0')
def git(*args):return subprocess.check_output(['git',*args],cwd=old,env=env).decode('utf-8').strip()
gitstate={'branch':git('branch','--show-current'),'HEAD':git('rev-parse','HEAD'),'status':git('status','--porcelain=v1','--untracked-files=normal'),'staged':git('diff','--cached','--name-status')}
result={'status':'PASS'if not changed and gitstate==before['git']else 'FAIL','method':'full regular-file SHA256/size/mtime + reparse target metadata + Git branch/HEAD/staged/status; reparse targets not traversed; access times excluded','originalPath':str(old),'beforeEntries':len(a),'afterEntries':len(b),'changedEntries':changed,'gitUnchanged':gitstate==before['git'],'afterGit':gitstate,'commit':'NONE','push':'NONE'}
(new/'wp-a-evidence/original-v03-after.json').write_text(json.dumps({'git':gitstate,'entries':after},separators=(',',':')),encoding='utf-8')
(new/'wp-a-evidence/v03-protection-result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
manifest=new/'V0.4_BASELINE_MANIFEST.json';m=json.loads(manifest.read_bytes());m['originalProtection'].update({'status':result['status'],'afterSnapshot':'wp-a-evidence/original-v03-after.json','afterSnapshotSha256':sha(new/'wp-a-evidence/original-v03-after.json'),'result':'wp-a-evidence/v03-protection-result.json','changedEntries':changed,'gitUnchanged':result['gitUnchanged']});manifest.write_text(json.dumps(m,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':result['status'],'entries':len(b),'changedEntries':len(changed),'gitUnchanged':result['gitUnchanged']}),flush=True)
raise SystemExit(0 if result['status']=='PASS'else 1)
