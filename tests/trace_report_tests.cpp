#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_report.h"
#include "trace_cli.h"
#include "fake_trace_backend.h"
#include <fstream>
#include <memory>

using namespace analyzer;
using namespace analyzer::trace;
namespace {
struct Fixture {
    Result prior;
    IdentityLeases leases;
    FrozenSelection frozen;
    SessionRequest request;
    BackendDescriptor backend=testing::FakeBackend{}.describe();
    std::unique_ptr<SessionModel> model;
    BindingRegistration binding;
    TraceReportContext context;
    Fixture(unsigned count=1,bool unknownEnd=false,bool incompleteClose=false,CleanupStatus cleanup=CleanupStatus::complete,bool finish=true,bool activeIncomplete=false) {
        backend.buildId=sha256("N9 TEST_SEAM fixed descriptor input; not a native binary");
        wchar_t path[32768];const auto n=GetModuleFileNameW(nullptr,path,32768);REQUIRE(n>0);REQUIRE(n<32768);
        ObserveOptions options;options.pid=GetCurrentProcessId();options.exe=std::wstring(path,n);options.cycles=1;options.intervalMs=0;
        prior=observeWithLeases(options,leases);
        static unsigned sample=0;const std::filesystem::path evidence=ANALYZER_N9_REPORT_EVIDENCE;
        std::filesystem::create_directories(evidence);std::ofstream save(evidence/("observer-"+std::to_string(++sample)+".json"),std::ios::binary);save<<prior.report.dump(2)<<'\n';save.close();
        REQUIRE(prior.exitCode==0);REQUIRE(prior.report.at("runtimeObservation").at("status")=="complete");
        frozen=freezeTraceSelection(prior,leases,Scope::root);const auto& t=frozen.candidates.at(0);
        request.sessionId="trace:12345678-1234-1234-1234-123456789abc";request.nonce=std::string(32,'a');request.rootProcessId=t.processId;request.targets=frozen.attemptQueue;
        model=std::make_unique<SessionModel>(request,frozen.candidates,backend);
        binding.processId=t.processId;binding.processEvidenceId=t.processEvidenceId;binding.api="GetLocalTime";binding.apiCandidates={"GetLocalTime"};binding.apiModule="kernel32.dll";
        binding.exportModule="kernel32.dll";binding.exportModulePath="C:\\Windows\\System32\\kernel32.dll";binding.implementationModule="kernelbase.dll";binding.implementationModulePath="C:\\Windows\\System32\\kernelbase.dll";
        binding.address="0x0000000010001000";binding.resolution=Resolution::export_address;binding.bindingId=bindingId(request.sessionId,binding);
        REQUIRE_FALSE(model->accept(AttachAttemptStarted{t.processId},"2026-10-03T00:00:00.000Z"));
        REQUIRE_FALSE(model->accept(Ready{t.processId,true,{binding}},"2026-10-03T00:00:00.000Z"));
        REQUIRE_FALSE(model->startRecording({t.processId}));
        Coverage open{t.processId,binding.bindingId,0,{"2026-10-03T00:00:00.100Z",{},{},{},false},BindingStatus::active_window,{}};
        REQUIRE_FALSE(model->accept(open,"2026-10-03T00:00:00.100Z"));
        for(unsigned i=1;i<=count;++i){EventEntry e;e.eventId="te:"+request.sessionId.substr(6)+":"+t.processId+":"+std::to_string(i);e.sessionId=request.sessionId;e.observedAt="2026-10-03T00:00:00.500Z";e.sequence=std::to_string(i);
            e.pid=t.pid;e.tid=123;e.processId=t.processId;e.creationTimeTicks=t.creationTimeTicks;e.processPath=t.path;e.processEvidenceId=t.processEvidenceId;e.runtimeArchitecture=t.runtimeArchitecture;
            e.bindingId=binding.bindingId;e.api=binding.api;e.apiCandidates=binding.apiCandidates;e.apiModule=binding.apiModule;e.implementationModule=binding.implementationModule;e.implementationModulePath=binding.implementationModulePath;
            e.callerStatus=CallerStatus::unknown;e.callerReason="TEST_SEAM unreported caller map";e.timezoneContext=TimezoneContext::system_default_requested;
            e.provenance={descriptorId(backend),backend.agentBuildHash,specVersion,t.processEvidenceId,binding.bindingId};
            REQUIRE_FALSE(model->accept(EventBatch{t.processId,i,{e}},"2026-10-03T00:00:00.600Z"));}
        if(!unknownEnd){auto close=open;close.window.activeUntil="2026-10-03T00:00:01.000Z";close.window.complete=!incompleteClose;
            if(count){close.window.sequenceFirst="1";close.window.sequenceLast=std::to_string(count);}
            if(incompleteClose){close.status=activeIncomplete?BindingStatus::active_window:BindingStatus::partial;close.reasonCodes={FailureCode::trace_cancelled};}
            REQUIRE_FALSE(model->accept(close,"2026-10-03T00:00:01.000Z"));}
        if(finish){model->requestStop(unknownEnd || incompleteClose?StopReason::cancelled:StopReason::duration_elapsed);model->finish(cleanup);}
        context.model=model.get();context.request=&request;context.backend=&backend;context.frozen=&frozen;context.cleanup.status=cleanup;context.cleanup.affectedProcessIds={t.processId};
        context.startedAt="2026-10-03T00:00:00.000Z";context.completedAt="2026-10-03T00:00:01.500Z";context.recordingStartedAt="2026-10-03T00:00:00.100Z";context.recordingEndedAt="2026-10-03T00:00:01.100Z";
    }
    Result report(){return finalizeTraceReport(prior,context);}
};
}
TEST_CASE("N9 report existing model raw aggregate t evidence closure and immutable prior") {
    Fixture f(7);const auto out=f.report();CHECK(out.exitCode==0);CHECK(out.report.at("schemaRevision")==4);CHECK(out.report.at("trace").at("status")=="complete");
    CHECK(out.report.at("trace").at("events").size()==7);REQUIRE(out.report.at("trace").at("aggregates").size()==1);
    CHECK(out.report.at("trace").at("aggregates").at(0).at("count")==7);CHECK(out.report.at("trace").at("events").at(0).at("receivedAt")=="2026-10-03T00:00:00.600Z");
    CHECK(out.report.at("traceFindings").at(0).at("status")=="observed");CHECK(out.report.at("framework")==f.prior.report.at("framework"));CHECK(out.report.at("runtimeObservation")==f.prior.report.at("runtimeObservation"));
    CHECK_NOTHROW(validateTraceReport(out.report,&f.prior.report,&f.context,&f.frozen.candidates));
    std::ofstream save(std::filesystem::path(ANALYZER_N9_REPORT_EVIDENCE)/"model-report.json",std::ios::binary);save<<out.report.dump(2)<<'\n';
}
TEST_CASE("N9 report zero complete and unknown or real incomplete closing facts") {
    Fixture zero(0);auto r=zero.report();CHECK(r.report.at("trace").at("selection").at("targets").at(0).at("status")=="recorded");
    CHECK(r.report.at("traceFindings").at(0).at("status")=="not_observed_in_window");CHECK(r.report.at("evidence")==zero.prior.report.at("evidence"));
    for(const auto variant:{0,1,2}){Fixture f(0,variant==0,variant==1,variant==2?CleanupStatus::unconfirmed:CleanupStatus::complete);r=f.report();
        CHECK(r.exitCode==8);CHECK(r.report.at("trace").at("status")=="partial");CHECK(r.report.at("traceFindings").at(0).at("status")!="not_observed_in_window");
        CHECK(r.report.at("trace").at("cleanup").at("status")== (variant==2?"unconfirmed":"complete"));
        CHECK(r.report.at("trace").at("bindings").at(0).at("windows").at(0).at("activeUntil").is_null()==(variant==0));}
}
TEST_CASE("N9 report real incomplete close cannot promote final binding coverage") {
    Fixture f(0,false,true,CleanupStatus::complete,true,true);const auto r=f.report();CHECK(r.exitCode==8);CHECK(r.report.at("trace").at("bindings").at(0).at("status")=="partial");
    CHECK_FALSE(r.report.at("trace").at("bindings").at(0).at("windows").at(0).at("activeUntil").is_null());CHECK(r.report.at("traceFindings").at(0).at("status")=="partial");
}
TEST_CASE("N9 report dynamic generation history idempotence and retired binding rejection") {
    Fixture f(1,false,false,CleanupStatus::complete,false);CHECK_THROWS_AS(f.report(),std::invalid_argument);
    const auto old=f.model->events().at(0);CHECK_FALSE(f.model->accept(EventBatch{f.binding.processId,2,{old.entry}},"2026-10-03T00:00:09.000Z"));CHECK(f.model->events().at(0).receivedAt==old.receivedAt);CHECK(f.model->events().size()==1);
    auto next=f.binding;next.generation=1;next.bindingId=bindingId(f.request.sessionId,next);REQUIRE(next.bindingId!=f.binding.bindingId);
    REQUIRE_FALSE(f.model->accept(BindingRegistered{next.processId,next},"2026-10-03T00:00:02.000Z"));
    Coverage opened{next.processId,next.bindingId,1,{"2026-10-03T00:00:02.100Z",{},{},{},false},BindingStatus::active_window,{}};REQUIRE_FALSE(f.model->accept(opened,"2026-10-03T00:00:02.100Z"));
    auto e=old.entry;e.bindingId=next.bindingId;e.provenance.bindingId=next.bindingId;e.sequence="2";e.eventId="te:"+f.request.sessionId.substr(6)+":"+e.processId+":2";e.observedAt="2026-10-03T00:00:02.200Z";
    REQUIRE_FALSE(f.model->accept(EventBatch{e.processId,3,{e}},"2026-10-03T00:00:02.300Z"));auto closing=opened;closing.window.activeUntil="2026-10-03T00:00:03.000Z";closing.window.complete=true;closing.window.sequenceFirst="2";closing.window.sequenceLast="2";REQUIRE_FALSE(f.model->accept(closing,"2026-10-03T00:00:03.000Z"));
    auto late=old.entry;late.sequence="3";late.eventId="te:"+f.request.sessionId.substr(6)+":"+late.processId+":3";const auto error=f.model->accept(EventBatch{late.processId,4,{late}},"2026-10-03T00:00:04.000Z");REQUIRE(error);CHECK(error->code==FailureCode::protocol_error);CHECK(f.model->events().size()==2);
    f.model->requestStop(StopReason::duration_elapsed);f.model->finish(CleanupStatus::complete);const auto r=f.report();CHECK(r.exitCode==8);CHECK(r.report.at("trace").at("bindings").size()==2);CHECK(r.report.at("trace").at("events").size()==2);CHECK(r.report.at("trace").at("aggregates").size()==2);
    auto conflict=old.entry;conflict.observedAt="changed";CHECK(f.model->accept(EventBatch{conflict.processId,5,{conflict}},"later")->code==FailureCode::protocol_error);
}
TEST_CASE("N9 report standalone validator forbids false recorded and negative module inference") {
    Fixture f(0);const auto good=f.report().report;
    for(unsigned variant=0;variant<5;++variant){auto bad=good;
        if(variant==0)bad["trace"]["bindings"][0]["windows"][0]["activeUntil"]=nullptr;
        if(variant==1)bad["trace"]["bindings"][0]["windows"][0]["complete"]=false;
        if(variant==2)bad["trace"]["cleanup"]["status"]="unconfirmed";
        if(variant==3)bad["trace"]["loss"]["lossUnknown"]=true;
        if(variant==4)bad["traceFindings"][0]["status"]="observed";
        CHECK_THROWS_AS(validateTraceReport(bad),std::exception);}
}
TEST_CASE("N9 final driver error cannot promote known zero windows into a negative Finding") {
    Fixture f(0);f.context.failures.push_back({FailureCode::ipc_error,Stage::transport,{},{},{},"TEST_SEAM actual driver failure input after retained close"});
    const auto r=f.report();CHECK(r.exitCode==8);CHECK(r.report.at("trace").at("status")=="partial");CHECK(r.report.at("analysis").at("status")=="partial");CHECK(r.report.at("traceFindings").at(0).at("status")=="partial");CHECK(r.report.at("trace").at("cleanup").at("status")=="complete");
}
TEST_CASE("N9 report malformed references sources scalar types and synthetic end reject") {
    Fixture f;const auto good=f.report().report;
    for(unsigned kind=0;kind<14;++kind){auto r=good;INFO(kind);
        switch(kind){
        case 0:r["schemaRevision"]=3;break;
        case 1:r["trace"]["events"][0]["registry"]={{"value","forbidden"}};break;
        case 2:r["trace"]["events"][0]["eventKind"]="registry_read";break;
        case 3:r["trace"]["events"].push_back(r["trace"]["events"][0]);break;
        case 4:r["trace"]["selection"]["targets"][0]["status"]="selected";break;
        case 5:r["trace"]["selection"]["targets"][0]["creationTimeTicks"]=1.0;break;
        case 6:r["trace"]["events"][0]["receivedAt"]="2026-10-03T00:00:00.900Z";break;
        case 7:r["trace"]["bindings"][0]["windows"][0]["activeUntil"]="2026-10-03T00:00:01.500Z";break;
        case 8:r["trace"]["aggregates"][0]["count"]=1.0;break;
        case 9:r["trace"]["events"][0]["fridaRawMessage"]="secret";break;
        case 10:r["trace"]["events"][0]["provenance"]["bindingId"]="tb:unknown";break;
        case 11:r["framework"]["type"]="rewritten-by-trace";break;
        case 12:r["trace"]["bindings"][0]["generation"]=1;break;
        case 13:r["trace"]["selection"]["excluded"].push_back({{"processId",f.request.rootProcessId},{"pid",f.request.targets[0].pid},{"reasonCode","PROCESS_BUDGET"}});break;}
        CHECK_THROWS_AS(validateTraceReport(r,&f.prior.report,&f.context,&f.frozen.candidates),std::exception);}
    auto wrong=f.frozen.candidates;wrong[0].processId="p:1:1";CHECK_THROWS_AS(validateTraceReport(good,&f.prior.report,&f.context,&wrong),std::exception);
}
TEST_CASE("N9 report actual invalid PID preflight keeps error and no identity or facts") {
    ObserveOptions o;o.pid=MAXDWORD;o.cycles=1;o.intervalMs=0;IdentityLeases leases;auto prior=observeWithLeases(o,leases);REQUIRE(prior.exitCode!=0);
    TraceReportContext c;c.failures.push_back({FailureCode::not_observed,Stage::identity,{},{},ERROR_INVALID_PARAMETER,"Actual invalid PID Observer diagnostic"});
    auto r=finalizeTraceReport(prior,c);CHECK(r.exitCode==8);CHECK(r.report.at("analysis").at("status")=="failed");CHECK(r.report.at("trace").at("sessionId").is_null());
    CHECK(r.report.at("trace").at("selection").at("rootProcessId").is_null());CHECK(r.report.at("trace").at("selection").at("targets").empty());CHECK(r.report.at("trace").at("events").empty());
    CHECK(r.report.at("diagnostics").at(0)==prior.report.at("diagnostics").at(0));CHECK(r.report.at("evidence").empty());
}
TEST_CASE("N9 trace CLI bounded defaults selectors and forbidden options") {
    const auto d=parseTraceOptions({L"--pid",L"1"});CHECK(d.scope==Scope::root);CHECK(d.limits.durationMs==5000);CHECK(d.limits.maxEvents==20000);CHECK(d.observation.cycles==1);CHECK(d.observation.intervalMs==0);
    CHECK_NOTHROW(parseTraceOptions({L"--pid",L"4294967295",L"--exe",L"C:\\Unicode\\中文.exe",L"--duration-ms",L"1",L"--max-events",L"4",L"--scope",L"existing-tree"}));
    for(const auto& bad:std::vector<std::vector<std::wstring>>{{},{L"--pid",L"0"},{L"--pid",L"4294967296"},{L"--pid",L"1",L"--pid",L"2"},{L"--pid",L"1",L"--duration-ms",L"30001"},{L"--pid",L"1",L"--max-events",L"20001"},{L"--pid",L"1",L"--scope",L"tree"},{L"--exe",L"a.exe",L"--baseline",L"b.json"}})CHECK_THROWS_AS(parseTraceOptions(bad),Error);
    for(const auto* key:{L"--cycles",L"--interval-ms",L"--script",L"--address",L"--backend",L"--profile",L"--registry",L"--spawn",L"--launch",L"--timezone",L"--elevate"})CHECK_THROWS_AS(parseTraceOptions({L"--pid",L"1",key,L"1"}),Error);
    const auto edge=parseTraceOptions({L"--baseline",L"original.json",L"--duration-ms",L"30000",L"--max-events",L"20000",L"--json",L"--verbose",L"--output",L"new.json"});CHECK(edge.limits.durationMs==30000);CHECK(edge.json);CHECK(edge.verbose);CHECK(edge.output==L"new.json");
}
