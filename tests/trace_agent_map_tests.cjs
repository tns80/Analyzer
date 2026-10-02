// Explicit TEST_SEAM of the actual fixed agent map/generation limit. No target.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('src/trace_agent_bringup.js','utf8');
class Pointer{constructor(n){this.n=BigInt(n);}add(n){return new Pointer(this.n+BigInt(n));}sub(p){return new Pointer(this.n-p.n);}compare(p){return this.n<p.n?-1:this.n>p.n?1:0;}toString(){return '0x'+this.n.toString(16);}}
function test(historical){
 let observer;const ctx=vm.createContext({Process:{attachModuleObserver(c){observer=c;return{};}},hex:p=>p.toString()});
 vm.runInContext('let active=true,readyResolved=false,budgetFailure=null,stopEpoch=null;',ctx);
 vm.runInContext(source.slice(source.indexOf('function exhaustBudget('),source.indexOf('function enqueueEvent(')),ctx);
 vm.runInContext(source.slice(source.indexOf('const modules = new Map();'),source.indexOf('// Read only bounded PE export metadata')),ctx);
 const mod=i=>({base:new Pointer(0x1000+i*0x100),size:0x100,name:`m${i}.dll`,path:`C:\\owned\\m${i}.dll`});
 for(let i=0;i<4096;i++){const m=mod(i);observer.onAdded(m);if(historical)observer.onRemoved(m);}
 assert.equal(vm.runInContext('budgetFailure',ctx),null);assert.equal(vm.runInContext('generations.size',ctx),4096);
 assert.equal(vm.runInContext('modules.size',ctx),historical?0:4096);
 observer.onAdded(mod(4096));assert.equal(vm.runInContext('budgetFailure',ctx),'TRACE_BUDGET_EXCEEDED');
 assert.equal(vm.runInContext('active',ctx),false);assert.equal(vm.runInContext('generations.size',ctx),4096);
 assert.equal(vm.runInContext('modules.size',ctx),historical?0:4096);
 assert.equal(ctx.callerAt(new Pointer(0x1000)).callerReason,'MODULE_SNAPSHOT_UNRELIABLE');
 const first=vm.runInContext('stopEpoch',ctx);ctx.exhaustBudget('OTHER_LATE_CAUSE');
 assert.equal(vm.runInContext('stopEpoch',ctx),first);assert.equal(vm.runInContext('budgetFailure',ctx),'TRACE_BUDGET_EXCEEDED');
}
test(false);test(true);console.log('PASS TEST_SEAM: actual4096 active/historical maps;4097 rejected; no unbounded history; immutable budget/stop epoch; caller unknown');
