// TEST_SEAM: actual fixed-agent queue/control/stop source; no target or backend.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const source=fs.readFileSync('src/trace_agent_bringup.js','utf8');
function harness(){
 const messages=[];
 const state={token:'token',bindingId:'owned-test',binding:{generation:0},from:'2026-10-01T00:00:00Z',until:null,first:null,last:null,terminal:false,listener:null,late:false};
 const c=vm.createContext({send:m=>messages.push(m),recv(){},setInterval(){},Interceptor:{flush(){}},bindingStates:new Map([['token',state]])});
 vm.runInContext('let active=true,sent=0,dropped=0,suppressed=0,lastLease=Date.now();',c);
 vm.runInContext(source.slice(source.indexOf('const eventQueue = [];'),source.indexOf('function logicalKey')),c);
 vm.runInContext(source.slice(source.indexOf('function windowNotice'),source.indexOf('function install')),c);
 vm.runInContext(source.slice(source.indexOf('function stop(reason)'),source.indexOf('recv(control);\nsetInterval')),c);
 const sizes=()=>vm.runInContext('({queue:eventQueue.length,flights:eventFlights.length,bytes:queuedEventBytes,active,dropped,closing})',c);
 const enqueue=(n,padding='')=>c.enqueueEvent({kind:'entry',sequence:String(n),bindingId:'owned-test',padding});
 const ack=m=>c.control({type:'eventsAccepted',lastSequence:m.lastSequence,accepted:[]});
 return{c,messages,sizes,enqueue,ack};
}
{
 const h=harness();for(let i=1;i<=256;i++)assert(h.enqueue(i));assert(!h.enqueue(257));
 assert.equal(h.sizes().queue,256);assert.equal(h.sizes().active,false);assert.equal(h.sizes().dropped,1);
 h.c.stop('TRACE_BUDGET_EXCEEDED');assert(h.sizes().flights<=2);assert(!h.messages.some(m=>m.kind==='closed'));
 let packets=0;const sequences=[];
 while(h.sizes().flights){const batch=h.messages.filter(m=>m.kind==='entries')[packets++];assert(batch);sequences.push(...batch.entries.map(e=>e.sequence));h.ack(batch);}
 assert.deepEqual(sequences,Array.from({length:256},(_,i)=>String(i+1)));
 assert.equal(h.sizes().queue,0);assert.equal(h.sizes().bytes,0);assert.equal(h.sizes().active,false);
 assert.equal(h.messages.at(-1).kind,'closed');assert.equal(h.messages.at(-1).droppedKnown,1);
 assert.throws(()=>h.ack(h.messages.find(m=>m.kind==='entries')),/PROTOCOL_ERROR/);assert.equal(h.sizes().active,false);
}
{
 const h=harness();let n=0;while(h.enqueue(++n,'x'.repeat(4096)))assert(h.sizes().bytes<=512*1024);
 assert(n<256);assert.equal(h.sizes().dropped,1);assert(h.sizes().bytes<=512*1024);
}
{
 const h=harness();assert(!h.enqueue(1,'中'.repeat(6000)));assert.equal(h.sizes().queue,0);assert.equal(h.sizes().dropped,1);
}
{
 const h=harness();for(let i=1;i<=80;i++)h.enqueue(i,'x'.repeat(2048));h.c.flushEvents();
 assert.equal(h.sizes().flights,2);const first=h.messages[0],second=h.messages[1];
 assert(Buffer.byteLength(JSON.stringify(first))<=64*1024);assert(Buffer.byteLength(JSON.stringify(second))<=64*1024);
 assert.throws(()=>h.ack(second),/PROTOCOL_ERROR/);assert.equal(h.sizes().flights,2);
 h.c.orderedControl({kind:'coverage',window:{bindingId:'owned-test'}});h.c.stop('requested');
 assert(!h.messages.some(m=>m.kind==='coverage'||m.kind==='closed'));
 let i=0;while(h.sizes().flights)h.ack(h.messages.filter(m=>m.kind==='entries')[i++]);
 assert.deepEqual(h.messages.slice(-2).map(m=>m.kind),['coverage','closed']);
}
console.log(JSON.stringify({status:'PASS',kind:'TEST_SEAM',targetAttach:'NOT_RUN',sourceSha256:crypto.createHash('sha256').update(source).digest('hex'),cases:4}));
