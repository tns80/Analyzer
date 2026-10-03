#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_report_admission.h"
#include "trace_raw_bytes.h"
#include "trace_cli.h"
#include "fake_trace_backend.h"
#include <cstdlib>
#include <new>
#include <fstream>
#include <iomanip>
#include <sstream>
using namespace analyzer;
using namespace analyzer::trace;
using namespace analyzer::trace::reportprojection;
namespace allocationProof {thread_local long long fail=-1;thread_local bool forbidden=false;thread_local unsigned long long attempts=0,failures=0;
#ifdef ANALYZER_N9_READY_DIAGNOSTIC
thread_local long long ordinal=-1;
HANDLE log=INVALID_HANDLE_VALUE;const char* phase="before-case";
void mark(const char* next){phase=next;if(log==INVALID_HANDLE_VALUE)return;char b[256];
    const int n=_snprintf_s(b,sizeof(b),_TRUNCATE,"phase=%s ordinal=%lld remaining=%lld forbidden=%d allocationAttempts=%llu failures=%llu\r\n",phase,ordinal,fail,forbidden,attempts,failures);
    DWORD wrote=0;if(n>0)WriteFile(log,b,n,&wrote,nullptr);FlushFileBuffers(log);}
void open(){log=CreateFileA(ANALYZER_N9_ADMISSION_EVIDENCE "/ready-diagnostic-phases.log",GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);mark("ready-case-start");}
void failed(){if(failures<32 || failures%1024==0)mark(phase);
    if(failures<=5){void* pcs[32]{};const auto count=CaptureStackBackTrace(0,32,pcs,nullptr);char b[2048];
        int pos=_snprintf_s(b,sizeof(b),_TRUNCATE,"ALLOCSTACK %llu %lld",failures,ordinal);
        for(unsigned i=0;i<count && pos>0 && pos<1900;++i)pos+=_snprintf_s(b+pos,sizeof(b)-pos,_TRUNCATE," %llx",reinterpret_cast<unsigned long long>(pcs[i]));
        OutputDebugStringA(b);}}

#else
void mark(const char*){}
#endif
}
void* operator new(std::size_t n){
    ++allocationProof::attempts;
    if(allocationProof::forbidden || allocationProof::fail==0){
        ++allocationProof::failures;
#ifdef ANALYZER_N9_READY_DIAGNOSTIC
        allocationProof::failed();
#endif
        throw std::bad_alloc();}if(allocationProof::fail>0)--allocationProof::fail;if(auto p=std::malloc(n?n:1))return p;throw std::bad_alloc();}
void* operator new[](std::size_t n){return ::operator new(n);}
void operator delete(void* p)noexcept{std::free(p);}
void operator delete[](void* p)noexcept{std::free(p);}
void operator delete(void* p,std::size_t)noexcept{std::free(p);}
void operator delete[](void* p,std::size_t)noexcept{std::free(p);}
namespace {
const std::string received="2026-10-03T04:00:00.600Z";
std::string address(unsigned n){std::ostringstream s;s<<"0x"<<std::hex<<std::setfill('0')<<std::setw(16)<<n;return s.str();}
void accepted(SessionModel& m,const BackendNotice& n){if(auto error=m.accept(n,received))throw std::runtime_error(codeName(error->code)+": "+error->message);}
struct Fixture {
    Result prior;IdentityLeases leases;FrozenSelection frozen;SessionRequest request;
    BackendDescriptor backend=testing::FakeBackend{}.describe();std::unique_ptr<SessionModel> model;
    BindingRegistration b;Coverage window;TraceReportContext context;std::shared_ptr<ReportAdmission> policy;
    Fixture(bool enable=true,bool prepare=true,bool attempt=true,const Fixture* source=nullptr){
        wchar_t self[32768];const auto length=GetModuleFileNameW(nullptr,self,32768);REQUIRE(length>0);
        ObserveOptions o;o.pid=GetCurrentProcessId();o.exe=std::wstring(self,length);o.cycles=1;o.intervalMs=0;
        prior=source?source->prior:observeWithLeases(o,leases);
        static unsigned observationOrdinal=0;std::filesystem::create_directories(ANALYZER_N9_ADMISSION_EVIDENCE);
        std::ofstream observer(std::filesystem::path(ANALYZER_N9_ADMISSION_EVIDENCE)/("observer-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(++observationOrdinal)+".json"),std::ios::binary);observer<<prior.report.dump(2)<<'\n';observer.close();
        REQUIRE(prior.exitCode==0);REQUIRE(prior.report.at("runtimeObservation").at("status")=="complete");
        frozen=source?source->frozen:freezeTraceSelection(prior,leases,Scope::root);const auto& t=frozen.candidates.front();
        backend.buildId=sha256("N9 fixed admission TEST_SEAM descriptor, not a native binary");
        request.sessionId="trace:12345678-1234-1234-1234-123456789abc";request.nonce=std::string(32,'a');request.rootProcessId=t.processId;request.targets=frozen.attemptQueue;
        model=std::make_unique<SessionModel>(request,frozen.candidates,backend);
        context.model=model.get();context.request=&request;context.backend=&backend;context.frozen=&frozen;
        context.startedAt="2026-10-03T04:00:00.000Z";
        if(enable)policy=installN9ReportAdmission(*model,prior.report,context);
        b.processId=t.processId;b.processEvidenceId=t.processEvidenceId;b.api="GetLocalTime";b.apiCandidates={"GetLocalTime"};b.apiModule="kernel32.dll";
        b.exportModule="kernel32.dll";b.exportModulePath="C:\\Windows\\System32\\kernel32.dll";
        b.implementationModule="kernelbase.dll";b.implementationModulePath="C:\\Windows\\System32\\kernelbase.dll";
        b.address=address(0x10001000);b.resolution=Resolution::export_address;b.bindingId=bindingId(request.sessionId,b);
        if(attempt)accepted(*model,AttachAttemptStarted{t.processId});
        if(prepare){accepted(*model,Ready{t.processId,true,{b}});REQUIRE_FALSE(model->startRecording({t.processId}));
            window={t.processId,b.bindingId,0,{"2026-10-03T04:00:00.100Z",{},{},{},false},BindingStatus::active_window,{}};accepted(*model,window);}
    }
    EventEntry event(unsigned sequence,unsigned tid=123,const std::string& reason="TEST_SEAM unreported caller map")const{
        const auto& t=frozen.candidates.front();EventEntry e;e.eventId="te:"+request.sessionId.substr(6)+":"+t.processId+":"+std::to_string(sequence);e.sessionId=request.sessionId;e.sequence=std::to_string(sequence);e.observedAt="2026-10-03T04:00:00.500Z";
        e.pid=t.pid;e.tid=tid;e.processId=t.processId;e.creationTimeTicks=t.creationTimeTicks;e.processPath=t.path;e.processEvidenceId=t.processEvidenceId;e.runtimeArchitecture=t.runtimeArchitecture;
        e.bindingId=b.bindingId;e.api=b.api;e.apiCandidates=b.apiCandidates;e.apiModule=b.apiModule;e.implementationModule=b.implementationModule;e.implementationModulePath=b.implementationModulePath;
        e.callerStatus=CallerStatus::unknown;e.callerReason=reason;e.timezoneContext=TimezoneContext::system_default_requested;
        e.provenance={descriptorId(backend),backend.agentBuildHash,specVersion,t.processEvidenceId,b.bindingId};return e;
    }
    Json snapshot()const{
        Json out={{"normalizedBytes",model->normalizedBufferBytes()},{"status",static_cast<int>(model->status())},{"lifecycle",static_cast<int>(model->lifecycle())},{"bindings",Json::array()},{"events",Json::array()},{"diagnostics",Json::array()},{"targets",Json::array()}};
        for(const auto& [id,state]:model->bindings())out["bindings"].push_back(bindingValue(state,*model));
        for(const auto& e:model->events())out["events"].push_back(rawEventValue(e));
        for(const auto& d:model->diagnostics())out["diagnostics"].push_back(diagnosticValue(d));
        for(const auto& t:model->targets())out["targets"].push_back(Json::array({t.identity.processId,static_cast<int>(t.status),t.reasonCodes}));return out;
    }
    Result finish(bool close=true,CleanupStatus cleanup=CleanupStatus::complete){
        if(close){auto c=window;c.window.activeUntil="2026-10-03T04:00:00.800Z";c.window.complete=model->diagnostics().empty();
            c.status=c.window.complete?BindingStatus::active_window:BindingStatus::partial;
            for(const auto& e:model->events())if(e.entry.bindingId==b.bindingId){if(!c.window.sequenceFirst)c.window.sequenceFirst=e.entry.sequence;c.window.sequenceLast=e.entry.sequence;}
            auto error=model->accept(c,received);if(error)REQUIRE(error->code==FailureCode::trace_budget_exceeded);}
        model->requestStop(StopReason::duration_elapsed);model->finish(cleanup);context.cleanup.status=cleanup;context.cleanup.affectedProcessIds={b.processId};
        context.completedAt="2026-10-03T04:00:01.000Z";
        if(!window.window.activeFrom.empty()){context.recordingStartedAt=window.window.activeFrom;context.recordingEndedAt="2026-10-03T04:00:00.900Z";}
        auto result=finalizeTraceReport(prior,context);if(policy)CHECK_NOTHROW(policy->reconcile(result.report));return result;
    }
};
class FaultPolicy final:public OutputAdmission {
public:
    std::shared_ptr<ReportAdmission> actual;bool previewThrow=false,commitNoAllocation=false;
    explicit FaultPolicy(std::shared_ptr<ReportAdmission> p):actual(std::move(p)){}
    bool check(bool value){if(previewThrow)throw std::bad_alloc();if(value && commitNoAllocation)allocationProof::forbidden=true;return value;}
    bool binding(const SessionModel& m,const BindingRegistration& b)override{return check(actual->binding(m,b));}
    bool ready(const SessionModel& m,std::span<const BindingRegistration> b)override{return check(actual->ready(m,b));}
    bool event(const SessionModel& m,const TraceEvent& e)override{return check(actual->event(m,e));}
    bool coverage(const SessionModel& m,const Coverage& c)override{return check(actual->coverage(m,c));}
    bool notice(const SessionModel& m,const BackendNotice& n)override{return check(actual->notice(m,n));}
    void committed(const SessionModel& m)noexcept override{allocationProof::mark("ledger-committed-enter");actual->committed(m);allocationProof::mark("ledger-committed-return");allocationProof::forbidden=false;}
    void discard()noexcept override{allocationProof::mark("ledger-discard-enter");actual->discard();allocationProof::mark("ledger-discard-return");allocationProof::forbidden=false;}
    void reset(const SessionModel& m)override{actual->reset(m);}
    void changed(const SessionModel& m)noexcept override{actual->changed(m);}
    std::size_t residentBytes()const noexcept override{return sizeof(*this)+actual->residentBytes();}
    std::size_t pendingResidentBytes()const noexcept override{return actual->pendingResidentBytes();}
    std::optional<std::uint64_t> refusedEvent(const EventEntry& e)override{return actual->refusedEvent(e);}
};
std::shared_ptr<FaultPolicy> fault(Fixture& f){
    auto p=std::make_shared<FaultPolicy>(std::make_shared<ReportAdmission>(f.prior.report,f.context));f.model->outputAdmission(p);f.policy=p->actual;
    accepted(*f.model,AttachAttemptStarted{f.b.processId});return p;
}
void evidence(const char* name,const Json& result){std::filesystem::create_directories(ANALYZER_N9_ADMISSION_EVIDENCE);std::ofstream save(std::filesystem::path(ANALYZER_N9_ADMISSION_EVIDENCE)/name,std::ios::binary);save<<result.dump(2)<<'\n';}
}
TEST_CASE("N9 policy wiring fixed trace and disabled internal path no attach"){
    Fixture disabled(false);CHECK_FALSE(disabled.model->outputAdmissionEnabled());auto d=disabled.event(1);accepted(*disabled.model,EventBatch{d.processId,1,{d}});
    const auto result=disabled.finish();CHECK(result.report.at("schemaRevision")==4);CHECK_FALSE(disabled.model->outputAdmissionEnabled());
    Fixture enabled;CHECK(enabled.model->outputAdmissionEnabled());CHECK(enabled.policy->charge()<normalCeiling);CHECK(enabled.policy->residentBytes()<1024*1024);
    CHECK(parseTraceOptions({L"--pid",L"1"}).limits.maxTraceBytes==appendedLimit);
    CHECK_THROWS_AS(parseTraceOptions({L"--pid",L"1",L"--max-trace-json",L"1"}),Error);
    evidence("wiring.json",{{"status","PASS"},{"level","TEST_SEAM"},{"targetAttach","NOT_RUN"},{"defaultModelPolicy",false},{"fixedN9InstalledPolicy",true},{"normalCeiling",normalCeiling}});
}
TEST_CASE("N9 admission canonical escaping and fixed exact ceiling arithmetic"){
    for(const std::string& text:std::vector<std::string>{"quote\"","slash/back\\",std::string("control\x01\n\t"),"中文é🙂"}){
        CHECK(encodedBytes(Json(text))==Json(text).dump().size());Fixture f;const auto e=f.event(1,123,text);auto before=f.policy->charge();const auto p=f.policy->previewEvent(*f.model,{e,received});
        CHECK(p.accepted);CHECK(f.policy->charge()==before);accepted(*f.model,EventBatch{e.processId,1,{e}});CHECK(f.policy->charge()==p.projected);
        const auto r=f.finish();CHECK(appendedBytes(r.report)<=f.policy->charge()+ReportAdmission::terminalMaximumDelta());CHECK_NOTHROW(validateTraceReport(r.report));
    }
    CHECK(ReportAdmission::fits(normalCeiling));CHECK_FALSE(ReportAdmission::fits(normalCeiling+1));CHECK(normalCeiling+terminalReserve==appendedLimit);
}
TEST_CASE("N9 new existing aggregate digit changes IDs references and duplicate free"){
    Fixture f;for(unsigned i=1;i<=1000;++i){auto e=f.event(i,123);const auto p=f.policy->previewEvent(*f.model,{e,received});REQUIRE(p.accepted);
        accepted(*f.model,EventBatch{e.processId,i,{e}});CHECK(f.policy->charge()==p.projected);
        if(i==9 || i==10 || i==99 || i==100 || i==999 || i==1000){CHECK(aggregateTrace(*f.model).front().count==i);}
    }
    const auto added=f.event(1001,1);const auto prospective=f.policy->previewEvent(*f.model,{added,received});accepted(*f.model,EventBatch{added.processId,1001,{added}});CHECK(f.policy->charge()==prospective.projected);
    const auto first=f.model->events().front();const auto charge=f.policy->charge();accepted(*f.model,EventBatch{first.entry.processId,1002,{first.entry}});
    CHECK(f.policy->charge()==charge);CHECK(f.model->events().front().receivedAt==first.receivedAt);
    const auto old=f.prior.report;const auto r=f.finish();CHECK(r.report.at("runtimeObservation")==old.at("runtimeObservation"));
    for(std::size_t i=0;i<old.at("evidence").size();++i)CHECK(r.report.at("evidence").at(i)==old.at("evidence").at(i));
    CHECK(r.report.at("trace").at("aggregates").size()==2);CHECK(r.report.at("traceFindings").front().at("traceEvidenceIds").size()==2);
    CHECK(appendedBytes(r.report)<=f.policy->charge()+ReportAdmission::terminalMaximumDelta());CHECK_NOTHROW(validateTraceReport(r.report,&old,&f.context,&f.frozen.candidates));
}
TEST_CASE("N9 hook install failure before any coverage preserves reason without invented window"){
    Fixture fail(true,false);accepted(*fail.model,Ready{fail.b.processId,true,{fail.b}});
    accepted(*fail.model,TraceFailure{FailureCode::hook_install_failed,Stage::hook,fail.b.processId,fail.b.bindingId,{},"TEST_SEAM initial hook install failure"});
    const auto fr=fail.finish(false,CleanupStatus::unconfirmed);const auto& b=fr.report.at("trace").at("bindings").front();
    CHECK(b.at("status")=="failed");CHECK(b.at("windows").empty());CHECK(b.at("reasonCodes")==Json::array({"HOOK_INSTALL_FAILED"}));
    CHECK(fr.report.at("trace").at("events").empty());CHECK(fr.report.at("trace").at("aggregates").empty());
    for(const auto& e:fr.report.at("evidence"))CHECK(e.at("source")!="trace");
    for(const auto& f:fr.report.at("traceFindings")){CHECK(f.at("traceEvidenceIds").empty());CHECK(f.at("status")!="not_observed_in_window");}
    CHECK_NOTHROW(validateTraceReport(fr.report,&fail.prior.report,&fail.context,&fail.frozen.candidates));
}
TEST_CASE("N9 valid coverage then stop preserves real incomplete and unknown close independently"){
    Fixture f;auto c=f.window;c.window.activeUntil="2026-10-03T04:00:00.700Z";c.window.complete=false;c.status=BindingStatus::partial;c.reasonCodes={FailureCode::trace_cancelled};
    const auto p=f.policy->previewCoverage(*f.model,c);accepted(*f.model,c);CHECK(f.policy->charge()==p.projected);
    f.model->requestStop(StopReason::cancelled);const auto real=f.finish(false);const auto& b=real.report.at("trace").at("bindings").front();
    CHECK(b.at("status")=="partial");CHECK(b.at("windows").size()==1);CHECK(b.at("windows").front().at("activeFrom")==f.window.window.activeFrom);
    CHECK(b.at("windows").front().at("activeUntil")==c.window.activeUntil);CHECK_FALSE(b.at("windows").front().at("complete").get<bool>());
    CHECK(real.report.at("traceFindings").front().at("status")!="not_observed_in_window");
    Fixture null;const auto r=null.finish(false);CHECK(r.report.at("trace").at("cleanup").at("status")=="complete");
    CHECK(r.report.at("trace").at("bindings").front().at("status")=="partial");CHECK(r.report.at("trace").at("bindings").front().at("windows").front().at("activeUntil").is_null());
    CHECK_FALSE(r.report.at("trace").at("bindings").front().at("windows").front().at("complete").get<bool>());
    CHECK(r.report.at("traceFindings").front().at("status")!="not_observed_in_window");
    CHECK_NOTHROW(validateTraceReport(real.report,&f.prior.report,&f.context,&f.frozen.candidates));CHECK_NOTHROW(validateTraceReport(r.report,&null.prior.report,&null.context,&null.frozen.candidates));
}
TEST_CASE("N9 Ready allocation preview exceptions no ghosts and nonallocating commit"){
#ifdef ANALYZER_N9_READY_DIAGNOSTIC
    allocationProof::open();
#endif
    Fixture f(false,false,false);auto p=fault(f);auto second=f.b;second.api="GetDynamicTimeZoneInformation";second.apiCandidates={*second.api};second.bindingId=bindingId(f.request.sessionId,second);
    const BackendNotice ready=Ready{f.b.processId,true,{f.b,second}};const auto before=f.snapshot();const auto charge=p->actual->charge();
    allocationProof::mark("forced-preview-throw");p->previewThrow=true;CHECK_THROWS_AS(f.model->accept(ready,received),std::bad_alloc);CHECK(f.snapshot()==before);CHECK(p->actual->charge()==charge);CHECK(p->actual->pendingResidentBytes()==0);p->previewThrow=false;
    unsigned throws=0;for(long long ordinal=0;;++ordinal){
#ifdef ANALYZER_N9_READY_DIAGNOSTIC
        allocationProof::ordinal=ordinal;allocationProof::mark("allocation-sweep-before-accept");
#endif
        allocationProof::fail=ordinal;bool failed=false;
        try{auto error=f.model->accept(ready,received);allocationProof::fail=-1;REQUIRE_FALSE(error);}catch(const std::bad_alloc&){allocationProof::fail=-1;failed=true;}
        if(!failed)break;++throws;CHECK(f.snapshot()==before);CHECK(p->actual->charge()==charge);CHECK(p->actual->pendingResidentBytes()==0);
    }
    CHECK(throws>0);CHECK(f.model->bindings().size()==2);evidence("ready-exceptions.json",{{"allocationOrdinalsRejected",throws},{"status","PASS"},{"level","TEST_SEAM"}});
    Fixture noAlloc(false,false,false);auto q=fault(noAlloc);
    const auto original=noAlloc.snapshot();const auto initialCharge=q->actual->charge();
    const BindingRegistration candidate=noAlloc.b;
    REQUIRE(q->actual->ready(*noAlloc.model,std::span(&candidate,1)));REQUIRE(q->actual->pendingResidentBytes()>0);
    const auto beforeDiscard=allocationProof::attempts;allocationProof::forbidden=true;q->actual->discard();allocationProof::forbidden=false;
    CHECK(allocationProof::attempts==beforeDiscard);CHECK(q->actual->charge()==initialCharge);CHECK(q->actual->pendingResidentBytes()==0);CHECK(noAlloc.snapshot()==original);
    const auto beforeEmptyCommit=allocationProof::attempts;allocationProof::forbidden=true;q->actual->committed(*noAlloc.model);allocationProof::forbidden=false;
    CHECK(allocationProof::attempts==beforeEmptyCommit);CHECK(noAlloc.snapshot()==original);CHECK(q->actual->charge()==initialCharge);
    // Destroy an uncommitted receipt and its owner under allocation prohibition.
    auto disposable=std::make_unique<ReportAdmission>(noAlloc.prior.report,noAlloc.context);disposable->reset(*noAlloc.model);
    REQUIRE(disposable->ready(*noAlloc.model,std::span(&candidate,1)));
    const auto beforeDestruction=allocationProof::attempts;allocationProof::forbidden=true;disposable.reset();allocationProof::forbidden=false;
    CHECK(allocationProof::attempts==beforeDestruction);CHECK(noAlloc.snapshot()==original);
    q->commitNoAllocation=true;CHECK_NOTHROW(accepted(*noAlloc.model,Ready{noAlloc.b.processId,true,{noAlloc.b}}));CHECK_FALSE(allocationProof::forbidden);
    CHECK(noAlloc.model->bindings().size()==1);CHECK(q->actual->pendingResidentBytes()==0);const auto afterCommit=noAlloc.snapshot();const auto afterCharge=q->actual->charge();
    const auto beforeCommittedCleanup=allocationProof::attempts;allocationProof::forbidden=true;q->actual->discard();q->actual->committed(*noAlloc.model);allocationProof::forbidden=false;
    CHECK(allocationProof::attempts==beforeCommittedCleanup);CHECK(noAlloc.snapshot()==afterCommit);CHECK(q->actual->charge()==afterCharge);
    const auto duplicate=noAlloc.model->accept(Ready{noAlloc.b.processId,true,{noAlloc.b}},received);REQUIRE(duplicate);CHECK(duplicate->code==FailureCode::protocol_error);
    CHECK(noAlloc.snapshot().at("bindings")==afterCommit.at("bindings"));CHECK(q->actual->charge()==afterCharge);CHECK(q->actual->pendingResidentBytes()==0);
    // Existing registration idempotency is preserved on the legal recording path.
    REQUIRE_FALSE(f.model->startRecording({f.b.processId}));const auto identicalCharge=p->actual->charge();
    const auto identicalBindings=f.snapshot().at("bindings");accepted(*f.model,BindingRegistered{f.b.processId,f.b});
    CHECK(p->actual->charge()==identicalCharge);CHECK(f.snapshot().at("bindings")==identicalBindings);CHECK(p->actual->pendingResidentBytes()==0);
}
TEST_CASE("N9 event receipt allocation exceptions preview unchanged and commit no allocation"){
    Fixture f(false,false,false);auto p=fault(f);accepted(*f.model,Ready{f.b.processId,true,{f.b}});REQUIRE_FALSE(f.model->startRecording({f.b.processId}));
    f.window={f.b.processId,f.b.bindingId,0,{"2026-10-03T04:00:00.100Z",{},{},{},false},BindingStatus::active_window,{}};accepted(*f.model,f.window);
    auto e=f.event(1);const BackendNotice batch=EventBatch{e.processId,1,{e}};const auto before=f.snapshot();const auto charge=f.policy->charge();
    p->previewThrow=true;CHECK_THROWS_AS(f.model->accept(batch,received),std::bad_alloc);CHECK(f.snapshot()==before);CHECK(f.policy->charge()==charge);CHECK(f.policy->pendingResidentBytes()==0);p->previewThrow=false;
    unsigned throws=0;for(long long ordinal=0;;++ordinal){allocationProof::fail=ordinal;bool failed=false;
        try{auto error=f.model->accept(batch,received);allocationProof::fail=-1;REQUIRE_FALSE(error);}catch(const std::bad_alloc&){allocationProof::fail=-1;failed=true;}
        if(!failed)break;++throws;CHECK(f.snapshot()==before);CHECK(f.policy->charge()==charge);CHECK(f.policy->pendingResidentBytes()==0);
    }
    CHECK(throws>0);auto next=f.event(2);p->commitNoAllocation=true;CHECK_NOTHROW(accepted(*f.model,EventBatch{next.processId,2,{next}}));CHECK_FALSE(allocationProof::forbidden);
    const auto beforeConflict=f.policy->charge();next.tid+=1;const auto conflict=f.model->accept(EventBatch{next.processId,3,{next}},received);REQUIRE(conflict);CHECK(conflict->code==FailureCode::protocol_error);CHECK(f.policy->charge()==beforeConflict);
    evidence("event-exceptions.json",{{"allocationOrdinalsRejected",throws},{"status","PASS"},{"level","TEST_SEAM"}});
}
TEST_CASE("N9 terminal reserve resident metadata bound and final hard limit defense"){
    const auto maximum=ReportAdmission::terminalMaximumDelta();CHECK(maximum<=terminalReserve);CHECK(maximum>2048*12);
    Fixture f;auto e=f.event(1);accepted(*f.model,EventBatch{e.processId,1,{e}});const auto r=f.finish();
    CHECK(f.model->normalizedBufferBytes()>=f.policy->residentBytes());CHECK(f.model->normalizedBufferBytes()<32*1024*1024);
    auto bad=r.report;bad["trace"]["status"]=bad["analysis"]["status"]=bad["analysis"]["stageStatus"]["trace"]="partial";
    TraceFailure error{FailureCode::script_error,Stage::collect,{},{},{},std::string(2048,'\x01')};
    const auto d=diagnosticValue(error);for(unsigned i=0;i<4200;++i)bad["trace"]["diagnostics"].push_back(d);
    CHECK(appendedBytes(bad)>appendedLimit);
    CHECK_THROWS_WITH(validateTraceReport(bad),"Trace appended JSON hard limit");
    evidence("terminal-bound.json",{{"maximumRequiredTerminalDelta",maximum},{"terminalReserve",terminalReserve},{"status","PASS"},{"level","CANONICAL_SERIALIZER_TEST_SEAM"}});
}
TEST_CASE("N9 atomic Ready admission refusal retains no registry or charge"){
    Fixture f(true,false);std::vector<BindingRegistration> bindings;
    for(unsigned generation=0;generation<64;++generation){auto b=f.b;b.generation=generation;b.address.reset();b.resolution=Resolution::unresolved;b.forwarderChain.clear();
        for(unsigned hop=0;hop<8;++hop){const std::string module(4096,'\x01'),symbol(4096,'\x02');b.forwarderChain.push_back({module,symbol,module+"."+symbol});}
        b.bindingId=bindingId(f.request.sessionId,b);bindings.push_back(std::move(b));}
    const auto charge=f.policy->charge();const auto error=f.model->accept(Ready{f.b.processId,true,bindings},received);REQUIRE(error);CHECK(error->code==FailureCode::trace_budget_exceeded);
    CHECK(f.policy->charge()==charge);CHECK(f.policy->pendingResidentBytes()==0);CHECK(f.model->bindings().empty());CHECK(f.model->events().empty());
    CHECK_FALSE(f.model->startRecording({f.b.processId})==std::nullopt);
    auto r=f.finish(false);CHECK(r.report.at("trace").at("status")=="failed");CHECK(r.report.at("trace").at("loss").at("stoppedByBudget")==true);CHECK_NOTHROW(validateTraceReport(r.report));
}
TEST_CASE("N9 disabled owned charge unchanged and enabled metadata explicitly charged"){
    Fixture disabled(false),enabled(true,true,true,&disabled);
    CHECK(enabled.model->normalizedBufferBytes()==disabled.model->normalizedBufferBytes()+sizeof(std::shared_ptr<OutputAdmission>)+enabled.policy->residentBytes());
    CHECK(enabled.policy->pendingResidentBytes()==0);
    for(unsigned i=1;i<=20;++i){const auto de=disabled.event(i,i),ee=enabled.event(i,i);accepted(*disabled.model,EventBatch{de.processId,i,{de}});accepted(*enabled.model,EventBatch{ee.processId,i,{ee}});}
    CHECK(enabled.model->normalizedBufferBytes()==disabled.model->normalizedBufferBytes()+sizeof(std::shared_ptr<OutputAdmission>)+enabled.policy->residentBytes());
    const auto d=disabled.finish(),e=enabled.finish();CHECK(d.report.at("trace")==e.report.at("trace"));
}
TEST_CASE("N9 capacity boundary02 old FAIL new bounded legal terminal"){
    // Same fixed capacity principle as boundary01; no native target attach or
    // claim that opaque escaping inputs are real system loader/caller facts.
    Fixture f;auto closed=f.window;closed.window.activeUntil="2026-10-03T04:00:00.200Z";closed.window.complete=true;accepted(*f.model,closed);
    for(unsigned generation=1;generation<64;++generation){
        f.b.generation=generation;f.b.forwarderChain.clear();f.b.resolution=Resolution::forwarder_resolved;
        for(unsigned hop=0;hop<8;++hop){std::string module(4096,'\\'),symbol(4094,'"');module.back()=symbol.back()=static_cast<char>('a'+hop);f.b.forwarderChain.push_back({module,symbol,module+"."+symbol});}
        f.b.exportModulePath="C:\\";for(unsigned i=0;i<4080;++i)*f.b.exportModulePath+="a\\";*f.b.exportModulePath+="kernel32.dll";
        f.b.bindingId=bindingId(f.request.sessionId,f.b);accepted(*f.model,BindingRegistered{f.b.processId,f.b});
        f.window={f.b.processId,f.b.bindingId,generation,{"2026-10-03T04:00:00.300Z",{},{},{},false},BindingStatus::active_window,{}};accepted(*f.model,f.window);
        if(generation<63){auto c=f.window;c.window.activeUntil="2026-10-03T04:00:00.400Z";c.window.complete=true;accepted(*f.model,c);}
    }
    std::string callerPath="C:\\";for(unsigned i=0;i<4080;++i)callerPath+="a\\";callerPath+="probe.dll";
    std::optional<TraceFailure> refusal;EventEntry refused;ReportAdmission::Decision decision;unsigned index=0;
    for(unsigned i=1;i<=20000;++i){auto e=f.event(i,i);e.callerStatus=CallerStatus::matched;e.callerReason.reset();e.callerAddress=address(i);e.callerModule="probe.dll";e.callerModulePath=callerPath;e.callerRva=address(0);e.callerGeneration=0;
        decision=f.policy->previewEvent(*f.model,{e,received});refusal=f.model->accept(EventBatch{e.processId,i,{e}},received);if(refusal){index=i;refused=e;break;}}
    REQUIRE(refusal);REQUIRE(refusal->code==FailureCode::trace_budget_exceeded);CHECK(decision.projected>normalCeiling);CHECK(f.policy->charge()==decision.before);CHECK_FALSE(f.model->hasEvent(refused.eventId));
    const auto events=f.model->events().size();const auto agg=aggregateTrace(*f.model);const auto lossCount=f.model->losses().size();const auto charge=f.policy->charge();
    auto repeated=f.model->accept(EventBatch{refused.processId,index,{refused}},received);REQUIRE(repeated);CHECK(f.model->losses().size()==lossCount);CHECK(f.model->events().size()==events);CHECK(f.policy->charge()==charge);
    auto result=f.finish();CHECK(result.report.at("trace").at("status")=="partial");CHECK(result.report.at("trace").at("loss").at("stoppedByBudget")==true);
    CHECK(result.report.at("trace").at("loss").at("droppedKnown")==1);CHECK(result.report.at("trace").at("loss").at("lossUnknown")==true);
    CHECK(result.report.at("trace").at("events").size()==events);CHECK(result.report.at("trace").at("aggregates").size()==agg.size());
    CHECK(result.report.at("runtimeObservation")==f.prior.report.at("runtimeObservation"));for(std::size_t i=0;i<f.prior.report.at("evidence").size();++i)CHECK(result.report.at("evidence").at(i)==f.prior.report.at("evidence").at(i));
    const auto actual=appendedBytes(result.report),projected=f.policy->charge()+ReportAdmission::terminalMaximumDelta();CHECK(actual<=projected);CHECK(actual<=appendedLimit);CHECK(f.model->normalizedBufferBytes()<32*1024*1024);
    CHECK_NOTHROW(validateTraceReport(result.report,&f.prior.report,&f.context,&f.frozen.candidates));
    evidence("boundary02.json",{{"status","PASS"},{"level","TEST_SEAM"},{"targetAttach","NOT_RUN"},{"firstRefusedTransaction",index},{"chargeBeforeCandidate",decision.before},{"candidateDelta",decision.delta},
        {"candidateProjectedTotal",decision.projected},{"normalCeiling",normalCeiling},{"terminalReserve",terminalReserve},{"maximumRequiredTerminalDelta",ReportAdmission::terminalMaximumDelta()},
        {"finalProjectedBytes",projected},{"finalActualBytes",actual},{"slackBytes",projected-actual},{"retainedBindings",f.model->bindings().size()},{"retainedEvents",events},{"aggregates",agg.size()},
        {"normalizedBytes",f.model->normalizedBufferBytes()},{"residentLedgerBytes",f.policy->residentBytes()},{"loss",result.report.at("trace").at("loss")},{"finalStatus",result.report.at("trace").at("status")},
        {"oldStaticRuntimeEquality",true},{"validator","PASS"}});
}

TEST_CASE("N9 coverage transaction exact normal ceiling accepts plus one refuses before commit"){
    Fixture f(true,false);std::vector<BindingRegistration> initial;
    for(unsigned generation=0;generation<63;++generation){auto b=f.b;b.generation=generation;b.address.reset();b.resolution=Resolution::unresolved;b.forwarderChain.clear();
        for(unsigned hop=0;hop<8;++hop){const std::string module(4096,'\x01'),symbol(4096,'\x02');b.forwarderChain.push_back({module,symbol,module+"."+symbol});}
        b.bindingId=bindingId(f.request.sessionId,b);initial.push_back(std::move(b));}
    f.b.generation=63;f.b.bindingId=bindingId(f.request.sessionId,f.b);initial.push_back(f.b);
    accepted(*f.model,Ready{f.b.processId,true,initial});REQUIRE_FALSE(f.model->startRecording({f.b.processId}));
    f.window={f.b.processId,f.b.bindingId,63,{"2026-10-03T04:00:00.100Z",{},{},{},false},BindingStatus::active_window,{}};accepted(*f.model,f.window);
    auto closing=f.window;closing.status=BindingStatus::partial;closing.reasonCodes={FailureCode::trace_cancelled};closing.window.activeUntil="2026-10-03T04:00:00.7Z";
    const auto minimal=f.policy->previewCoverage(*f.model,closing);REQUIRE(minimal.projected<normalCeiling);
    // Legal TEST_SEAM fractional UTC supplies an exact one-byte increment.
    const auto digits=1+normalCeiling-minimal.projected;closing.window.activeUntil="2026-10-03T04:00:00."+std::string(digits,'7')+"Z";
    const auto exact=f.policy->previewCoverage(*f.model,closing);REQUIRE(exact.projected==normalCeiling);
    SUBCASE("exact ceiling accepted"){
        accepted(*f.model,closing);CHECK(f.policy->charge()==normalCeiling);auto r=f.finish(false);
        CHECK_NOTHROW(validateTraceReport(r.report));CHECK(appendedBytes(r.report)<=appendedLimit);
        evidence("exact-ceiling.json",{{"status","PASS"},{"level","TEST_SEAM"},{"normalCeiling",normalCeiling},{"projectedNormalBytes",exact.projected},
            {"finalProjectedBytes",f.policy->charge()+ReportAdmission::terminalMaximumDelta()},{"finalActualBytes",appendedBytes(r.report)}});
    }
    SUBCASE("plus one rejects without window mutation"){
        const auto before=f.snapshot();const auto charge=f.policy->charge();closing.window.activeUntil->insert(closing.window.activeUntil->size()-1,1,'7');
        const auto plus=f.policy->previewCoverage(*f.model,closing);REQUIRE(plus.projected==normalCeiling+1);
        const auto error=f.model->accept(closing,received);REQUIRE(error);CHECK(error->code==FailureCode::trace_budget_exceeded);CHECK(f.policy->charge()==charge);CHECK(f.policy->pendingResidentBytes()==0);
        CHECK(f.snapshot().at("bindings")==before.at("bindings"));CHECK(f.model->events().empty());const auto r=f.finish(false);
        CHECK(r.report.at("trace").at("status")=="partial");CHECK(r.report.at("trace").at("loss").at("stoppedByBudget")==true);
        CHECK(r.report.at("traceFindings").front().at("status")!="not_observed_in_window");CHECK_NOTHROW(validateTraceReport(r.report));
        evidence("plus-one.json",{{"status","PASS"},{"level","TEST_SEAM"},{"normalCeiling",normalCeiling},{"candidateProjectedBytes",plus.projected},
            {"finalProjectedBytes",f.policy->charge()+ReportAdmission::terminalMaximumDelta()},{"finalActualBytes",appendedBytes(r.report)}});
    }
}
