// TEST_SEAM: actual fixed resolver/context source, no target or Frida.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('src/trace_timezone_profile.js','utf8');
const context=vm.createContext({});vm.runInContext(source+'\nthis.profile=timezoneProfile;this.resolve=resolveTimezoneProfile;this.classify=timezoneContext;',context);
const expected=['GetTimeZoneInformation','GetDynamicTimeZoneInformation','GetTimeZoneInformationForYear','GetLocalTime',
 'SystemTimeToTzSpecificLocalTime','SystemTimeToTzSpecificLocalTimeEx','TzSpecificLocalTimeToSystemTime','TzSpecificLocalTimeToSystemTimeEx',
 'FileTimeToLocalFileTime','_localtime32','_localtime32_s','_localtime64','_localtime64_s','_mktime32','_mktime64','_tzset','_get_timezone','_get_daylight','_get_dstbias'];
assert.deepEqual(Array.from(context.profile,x=>x.api),expected);assert(Object.isFrozen(context.profile));
const kernel={name:'kernelbase.dll',path:'C:\\kernelbase.dll'},crt={name:'ucrtbase.dll',path:'C:\\ucrtbase.dll'};
let available=new Map([[kernel.name,kernel],[crt.name,crt]]),forwarders=new Map(),addresses=new Map();
for(let n=0;n<expected.length;n++)addresses.set(expected[n],n+1);
const env={module:n=>available.get(n)||null,exportAddress:(m,s)=>addresses.has(s)?addresses.get(s):null,
 implementation:a=>a<=9?kernel:crt,hex:a=>'0x'+a.toString(16).padStart(16,'0'),forwarder:(m,s)=>forwarders.get(m.name+'!'+s)||null};
let bindings=context.resolve(env);assert.equal(bindings.length,19);assert(bindings.every(b=>b.resolution==='export_address'));
for(let n=0;n<19;n++){
 const item=bindings[n],args=[{isNull:()=>true},{isNull:()=>true}];
 assert.equal(context.classify(item,args),n<9?'system_default_requested':'unknown');
 if([2,4,5,6,7].includes(n)){args[n===2?1:0]={isNull:()=>false};assert.equal(context.classify(item,args),'explicit_argument');}
}
available.delete(crt.name);bindings=context.resolve(env);assert.equal(bindings.filter(b=>b.resolution==='unresolved').length,10);
assert(bindings.filter(b=>b.resolution==='unresolved').every(b=>b.address===null&&b.exportModulePath===null));
available.set(crt.name,crt);
addresses.set(expected[1],addresses.get(expected[0]));bindings=context.resolve(env);
assert.equal(bindings.length,18);const alias=bindings.find(b=>b.api===null);assert(alias);
assert.deepEqual(Array.from(alias.apiCandidates),[expected[1],expected[0]].sort());assert.equal(context.classify(alias,[]),'unknown');
addresses.set(expected[1],2);
// Directly evidenced API-set mapping and forwarder string.
available.set('api-ms-win-core-timezone-l1-1-0.dll',kernel);
forwarders.set(kernel.name+'!GetLocalTime','api-ms-win-core-timezone-l1-1-0.RealTime');
let b=context.resolve(env).find(b=>b.api==='GetLocalTime');assert.equal(b.resolution,'forwarder_resolved');assert.equal(b.forwarderChain.length,1);
available.delete('api-ms-win-core-timezone-l1-1-0.dll');b=context.resolve(env).find(b=>b.api==='GetLocalTime');
assert.equal(b.resolution,'resolved_address_chain_unknown');assert.equal(b.forwarderChain.length,0);
forwarders.set(kernel.name+'!GetLocalTime','kernelbase.GetLocalTime');b=context.resolve(env).find(b=>b.api==='GetLocalTime');
assert.equal(b.resolution,'unresolved');assert.equal(b.address,null);
forwarders.clear();
for(let n=0;n<8;n++)forwarders.set(kernel.name+'!'+(n===0?'GetLocalTime':'f'+n),'kernelbase.f'+(n+1));
b=context.resolve(env).find(b=>b.api==='GetLocalTime');assert.equal(b.resolution,'forwarder_resolved');assert.equal(b.forwarderChain.length,8);
forwarders.set(kernel.name+'!f8','kernelbase.f9');b=context.resolve(env).find(b=>b.api==='GetLocalTime');assert.equal(b.resolution,'unresolved');
forwarders.clear();env.forwarder=()=>undefined;b=context.resolve(env).find(b=>b.api==='GetLocalTime');
assert.equal(b.resolution,'resolved_address_chain_unknown');assert.equal(b.forwarderChain.length,0);
console.log('PASS: fixed 19 metadata, five pointer indexes, unknown CRT/aliases, missing UCRT, real mapping seam, forwarder, loop, eight-hop bound, unknown chain');
const isolated=vm.createContext({});
vm.runInContext(fs.readFileSync('tests/trace_lifecycle_profile.js','utf8')+'\n'+source+'\nthis.resolve=resolveTimezoneProfile;this.classify=timezoneContext;',isolated);
let probe=isolated.resolve(env).find(b=>b.api==='AnalyzerN5LifecycleProbe');
assert.equal(isolated.resolve(env).length,20);assert.equal(context.resolve(env).length,19);
assert.equal(probe.resolution,'unresolved');assert.equal(probe.apiModule,'analyzer-n5-lifecycle-probe.dll');
const owned={name:'analyzer-n5-lifecycle-probe.dll',path:'C:\\owned\\analyzer-n5-lifecycle-probe.dll'};
available.set(owned.name,owned);addresses.set('AnalyzerN5LifecycleProbe',100);
env.implementation=a=>a===100?owned:a<=9?kernel:crt;env.forwarder=()=>null;
probe=isolated.resolve(env).find(b=>b.api==='AnalyzerN5LifecycleProbe');
assert.equal(probe.resolution,'export_address');assert.equal(probe.implementationModulePath,owned.path);
assert.equal(isolated.classify(probe,[]),'unknown');assert.equal(context.resolve(env).length,19);
console.log('PASS: default19 versus TEST_ONLY20, shared resolver actual owned identity, missing/no address and unknown context');
