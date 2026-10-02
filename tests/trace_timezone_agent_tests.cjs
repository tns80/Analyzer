// TEST_SEAM executes actual fixed agent control/listeners/lifecycle, never Frida/OS.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const profile=fs.readFileSync('src/trace_timezone_profile.js','utf8');
const agent=fs.readFileSync('src/trace_agent_bringup.js','utf8');
class Pointer {
 constructor(n){this.n=BigInt(n);} add(n){return new Pointer(this.n+BigInt(n));}sub(p){return new Pointer(this.n-p.n);}
 compare(p){return this.n<p.n?-1:this.n>p.n?1:0;}toString(){return '0x'+this.n.toString(16);}isNull(){return this.n===0n;}
}
class UInt {constructor(n){this.n=BigInt(n);}add(n){return new UInt(this.n+BigInt(n));}toString(){return String(this.n);}}
const win=['GetTimeZoneInformation','GetDynamicTimeZoneInformation','GetTimeZoneInformationForYear','GetLocalTime','SystemTimeToTzSpecificLocalTime',
 'SystemTimeToTzSpecificLocalTimeEx','TzSpecificLocalTimeToSystemTime','TzSpecificLocalTimeToSystemTimeEx','FileTimeToLocalFileTime'];
const crtNames=['_localtime32','_localtime32_s','_localtime64','_localtime64_s','_mktime32','_mktime64','_tzset','_get_timezone','_get_daylight','_get_dstbias'];
function run(width,alias,probeCase=false,fault=null){
 const messages=[],listeners=new Map();let observer,clock=0;
 class OracleClock extends Date {
  constructor(...args){super(...(args.length?args:[1700000000000+clock]));}
  static now(){return 1700000000000+clock;}
 }
 const make=(name,base,names)=>({name,path:'C:\\'+name,base:new Pointer(base),size:0x1000,
  findExportByName(s){const n=names.indexOf(s);return n<0?null:new Pointer(base+0x100+(alias&&name==='kernelbase.dll'&&n===1?0:n)*16);},getExportByName(){return new Pointer(base);}});
 const kernel=make('kernelbase.dll',0x2000,win),ucrt=make('ucrtbase.dll',0x5000,crtNames),caller=make('fixture.exe',0x1000,[]);
 const modules=new Map([[kernel.name,kernel],[caller.name,caller]]);
 const process={id:42,pointerSize:width,attachModuleObserver(c){observer=c;for(const m of modules.values())c.onAdded(m);return{};},
  findModuleByName(n){return modules.get(n)||null;},findModuleByAddress(p){return Array.from(modules.values()).find(m=>p.compare(m.base)>=0&&p.compare(m.base.add(m.size))<0)||null;}};
 const sandbox={Process:process,kernel,Date:OracleClock,systemAbi:width===8?'win64':'stdcall',
  NativeFunction:function(){return ()=>new Pointer(0);},Memory:{allocUtf16String:s=>s},
  uint64:n=>new UInt(n),ptr:s=>new Pointer(BigInt(s)),send:m=>{messages.push(m);if(m.kind==='entries')messages.push(...m.entries);},recv(){},setInterval(){},
  Interceptor:{attach(p,callbacks){clock+=10;
   if(fault==='all' || (fault==='single' && p.toString()===kernel.findExportByName('GetLocalTime').toString()))throw new Error('controlled interceptor installation failure');
   assert(!listeners.has(p.toString()));listeners.set(p.toString(),callbacks);
   return{detach(){listeners.delete(p.toString());}};},flush(){}}};
 const context=vm.createContext(sandbox);vm.runInContext((probeCase?fs.readFileSync('tests/trace_lifecycle_profile.js','utf8')+'\n':'')+profile+'\n'+agent.slice(agent.indexOf('let active = false;')),context);
 context.control({type:'resolve'});const initial=messages.find(m=>m.kind==='bindings').bindings;
 assert.equal(initial.length,(alias?18:19)+(probeCase?1:0));assert.equal(initial.filter(i=>i.binding.resolution==='unresolved').length,10+(probeCase?1:0));
 const acks=initial.map((i,n)=>({token:i.token,bindingId:'tb:'+String(n).padStart(64,'0')}));
 assert.equal(listeners.size,0);context.control({type:'record',bindings:acks});
 if(fault!==null){
  const failures=messages.filter(m=>m.kind==='hookFailure');assert.equal(failures.length,fault==='all'?9:1);
  const windows=messages.find(m=>m.kind==='recording').windows;assert.equal(windows.length,fault==='all'?0:8);
  const failedIds=new Set(failures.map(f=>f.bindingId));assert(windows.every(w=>!failedIds.has(w.bindingId)));
  if(fault==='all'){assert.equal(listeners.size,0);assert.equal(messages.at(-1).kind,'closed');assert.equal(messages.at(-1).reason,'HOOK_INSTALL_FAILED');}
  else{assert.equal(listeners.size,8);context.control({type:'stop'});assert.equal(listeners.size,0);}
  return messages.length;
 }
 assert.equal(listeners.size,alias?8:9);
 const initialWindow=messages.find(m=>m.kind==='recording');assert.equal(initialWindow.windows.length,alias?8:9);
 // Independent clock advances while hooks install; no window may cover that gap.
 assert(initialWindow.windows.every(w=>w.activeFrom===new Date(1700000000000+clock).toISOString()));
 assert(initialWindow.windows.every(w=>w.generation===0));
 const call=(address,args=[new Pointer(0),new Pointer(0)])=>{
  const callbacks=listeners.get(address.toString());assert(callbacks);
  const receiver={returnAddress:new Pointer(0x1010),threadId:7,lastError:123};callbacks.onEnter.call(receiver,args);assert.equal(receiver.lastError,123);context.flushEvents();const packet=messages.findLast(m=>m.kind==='entries');if(packet)context.control({type:'eventsAccepted',lastSequence:packet.lastSequence,accepted:packet.entries.map(e=>({bindingId:e.bindingId,sequence:e.sequence}))});return callbacks;
 };
 call(kernel.findExportByName('GetLocalTime'));
 assert.equal(messages.at(-1).timezoneContext,'system_default_requested');
 if(!alias){call(kernel.findExportByName('GetTimeZoneInformationForYear'),[new Pointer(0),new Pointer(1)]);assert.equal(messages.at(-1).timezoneContext,'explicit_argument');}
 observer.onAdded(ucrt);modules.set(ucrt.name,ucrt); // Process cache is stale during onAdded.
 let registrations=messages.filter(m=>m.kind==='bindingRegistered');assert.equal(registrations.length,10);
 assert.equal(listeners.size,alias?8:9);assert(registrations.every(m=>m.binding.generation===1));
 for(let n=0;n<registrations.length;n++)context.control({type:'bindingAccepted',token:registrations[n].token,bindingId:'tb:'+String(100+n).padStart(64,'0')});
 assert.equal(listeners.size,alias?18:19);
 const old=call(ucrt.findExportByName('_localtime64'));assert.equal(messages.at(-1).timezoneContext,'unknown');
 observer.onRemoved(ucrt);modules.delete(ucrt.name);assert.equal(listeners.size,alias?8:9);
 const closed=messages.filter(m=>m.kind==='coverage'&&m.window.activeUntil!==null);assert.equal(closed.length,10);
 assert(closed.every(m=>m.window.generation===1&&m.window.status==='partial'));
 const before=messages.length;old.onEnter.call({returnAddress:new Pointer(0x1010),threadId:7,lastError:123},[]);assert.equal(messages.length,before);
 observer.onAdded(ucrt);modules.set(ucrt.name,ucrt);
 registrations=messages.filter(m=>m.kind==='bindingRegistered').slice(10);assert.equal(registrations.length,10);
 assert(registrations.every(m=>m.binding.generation===2));
 for(let n=0;n<registrations.length;n++)context.control({type:'bindingAccepted',token:registrations[n].token,bindingId:'tb:'+String(200+n).padStart(64,'0')});
 call(ucrt.findExportByName('_localtime64'));assert(messages.at(-1).bindingId.includes('0000000000000202'));
 if(probeCase){
  const name='AnalyzerN5LifecycleProbe',owned=make('analyzer-n5-lifecycle-probe.dll',0x8000,[name]);
  let oldProbe;
  for(const generation of [1,2]){
   observer.onAdded(owned);modules.set(owned.name,owned);
   const registration=messages.filter(m=>m.kind==='bindingRegistered'&&m.binding.api===name).at(-1);
   assert.equal(registration.binding.generation,generation);assert(!listeners.has(owned.findExportByName(name).toString()));
   context.control({type:'bindingAccepted',token:registration.token,bindingId:'tb:probe'+generation});
   oldProbe=call(owned.findExportByName(name),[]);assert.equal(messages.at(-1).timezoneContext,'unknown');
   observer.onRemoved(owned);modules.delete(owned.name);
   assert.equal(messages.at(-1).window.generation,generation);assert(messages.at(-1).window.activeUntil);
   const length=messages.length;oldProbe.onEnter.call({returnAddress:new Pointer(0x1010),threadId:7,lastError:123},[]);assert.equal(messages.length,length);
  }
  observer.onAdded(owned);modules.set(owned.name,owned);const pending=messages.at(-1);
  observer.onRemoved(owned);modules.delete(owned.name);assert.equal(messages.at(-1).kind,'bindingExpired');
  assert.throws(()=>context.control({type:'bindingAccepted',token:pending.token,bindingId:'tb:expired'}));
  assert(!listeners.has(owned.findExportByName(name).toString()));
 }
 context.control({type:'stop'});assert.equal(listeners.size,0);assert.equal(messages.at(-1).kind,'closed');
 assert.equal(messages.at(-1).droppedKnown,0);return messages.length;
}
for(const width of [4,8])for(const alias of [false,true])run(width,alias);
for(const width of [4,8])run(width,false,true);
for(const width of [4,8])for(const fault of ['single','all'])run(width,false,false,fault);
console.log('PASS: x86/x64 control ACK barrier, missing UCRT no windows, late registration, unload, same-address reload/new generation, stale listener rejection, alias dedup, context, lastError, cleanup');
