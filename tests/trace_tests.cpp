#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_model.h"
#include "trace_aggregate.h"
#include "fake_trace_backend.h"
#include "runtime.h"
#include "trace_initial_barrier.h"
#include "trace_host_deadlines.h"
#include "trace_driver_failure.h"
#include <set>
using namespace analyzer;
using namespace analyzer::trace;
using analyzer::trace::testing::FakeBackend;
namespace {
TargetIdentity identity(unsigned pid=42) { return {"p:"+std::to_string(pid)+":123",pid,"123","C:\\fixture.exe",Architecture::x64,"r:"+std::string(64,'b')}; }
SessionRequest request() {
    SessionRequest r;r.sessionId="trace:12345678-1234-1234-1234-123456789abc";r.nonce=std::string(32,'a');
    r.targets={identity()};r.rootProcessId=r.targets[0].processId;return r;
}
BindingRegistration binding(std::uint64_t generation=0,std::string api="GetLocalTime") {
    BindingRegistration b;b.processId=identity().processId;b.processEvidenceId=identity().processEvidenceId;
    b.api=api;b.apiCandidates={api};b.apiModule="kernel32.dll";b.exportModule="kernel32.dll";b.exportModulePath="C:\\Windows\\System32\\kernel32.dll";
    b.implementationModule="kernelbase.dll";b.implementationModulePath="C:\\Windows\\System32\\kernelbase.dll";
    b.address="0x0000000012345678";b.generation=generation;b.resolution=Resolution::export_address;
    b.bindingId=bindingId(request().sessionId,b);return b;
}
EventEntry event(const BindingRegistration& b=binding(),unsigned sequence=1) {
    const auto r=request(); const auto i=identity();const auto d=FakeBackend{}.describe();
    EventEntry e;e.sessionId=r.sessionId;e.sequence=std::to_string(sequence);e.eventId="te:"+r.sessionId.substr(6)+":"+i.processId+":"+e.sequence;
    e.observedAt="2026-09-28T00:00:00.000Z";e.pid=i.pid;e.tid=17;e.processId=i.processId;e.creationTimeTicks=i.creationTimeTicks;
    e.processPath=i.path;e.processEvidenceId=i.processEvidenceId;e.runtimeArchitecture=i.runtimeArchitecture;e.bindingId=b.bindingId;
    e.api=b.api;e.apiCandidates=b.apiCandidates;e.apiModule=b.apiModule;e.implementationModule=b.implementationModule;e.implementationModulePath=b.implementationModulePath;
    e.callerAddress="0x0000000010000030";e.callerModule="fixture.exe";e.callerModulePath=i.path;e.callerRva="0x0000000000000030";
    e.callerGeneration=0;e.callerStatus=CallerStatus::matched;e.timezoneContext=TimezoneContext::system_default_requested;
    e.provenance={descriptorId(d),d.agentBuildHash,specVersion,i.processEvidenceId,b.bindingId};return e;
}
SessionModel model() {auto r=request();return {r,r.targets,FakeBackend{}.describe()};}
Coverage opened(const BindingRegistration& b=binding()) { return {b.processId,b.bindingId,b.generation,{"2026-09-28T00:00:00.000Z",{},{},{},false},BindingStatus::active_window,{}}; }
void prepare(SessionModel& m,const std::vector<BindingRegistration>& bindings={binding()}) {
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{identity().processId},"host0"));
    REQUIRE_FALSE(m.accept(Ready{identity().processId,true,bindings},"host1"));
    REQUIRE_FALSE(m.startRecording({identity().processId}));
}
void closeWindow(SessionModel& m,const BindingRegistration& b,std::optional<std::string> first={},std::optional<std::string> last={}) {
    auto c=opened(b);c.window.activeUntil="2026-09-28T00:00:01.000Z";c.window.complete=true;c.window.sequenceFirst=first;c.window.sequenceLast=last;
    REQUIRE_FALSE(m.accept(c,"host-close"));
}
}
TEST_CASE("TR-017 TR-018 retained raw aggregation dedup sequence and stable identity") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    std::vector<EventEntry> raw;
    for (auto n:{1u,2u,10u,11u}) raw.push_back(event(binding(),n));
    raw.front().observedAt="2026-09-28T12:00:00.000Z";
    raw.back().observedAt="2026-09-28T01:00:00.000Z"; // Wall clock moved backward.
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,1,raw},"first receipt"));
    auto before=aggregateTrace(m);REQUIRE(before.size()==1);
    CHECK(before[0].coverageStatus==AggregateCoverage::partial);
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,2,raw},"second receipt"));
    CHECK(aggregateTrace(m)==before);CHECK(m.events().size()==4);
    for (const auto& e:m.events()) CHECK(e.receivedAt=="first receipt");
    closeWindow(m,binding(),"1","11");m.finish(CleanupStatus::complete);
    const auto final=aggregateTrace(m);REQUIRE(final.size()==1);const auto& a=final[0];
    CHECK(a.count==4);CHECK(a.countMeaning=="retained_entry_events");
    CHECK(a.firstObservedAt==raw.front().observedAt);CHECK(a.lastObservedAt==raw.back().observedAt);
    CHECK(a.eventIds==std::vector<std::string>{raw[0].eventId,raw[1].eventId,raw[2].eventId,raw[3].eventId});
    CHECK(a.coverageStatus==AggregateCoverage::complete);CHECK(a.aggregateId==before[0].aggregateId);
    CHECK(a.evidenceId==before[0].evidenceId);CHECK(aggregateTrace(m)==final);
    CHECK(a.aggregateId.starts_with("ta:"));CHECK(a.evidenceId.starts_with("t:"));
}
TEST_CASE("TR-016 TR-017 aggregate key separates thread caller generation status and context") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    for (unsigned n=1;n<=8;++n) {
        auto e=event(binding(),n);
        switch(n) {
        case 2:e.tid=18;break;
        case 3:e.callerAddress="0x0000000010000031";e.callerRva="0x0000000000000031";break;
        case 4:e.callerModulePath="C:\\caller_a.dll";e.callerModule="caller_a.dll";break;
        case 5:e.callerGeneration=1;break;
        case 6:e.timezoneContext=TimezoneContext::unknown;break;
        case 7:case 8:e.callerModule.reset();e.callerModulePath.reset();e.callerRva.reset();e.callerGeneration.reset();
            e.callerStatus=n==7?CallerStatus::unknown:CallerStatus::failed;e.callerReason=n==7?"UNMAPPED_ADDRESS":"MODULE_QUERY_FAILED";break;
        }
        REQUIRE_FALSE(m.accept(EventBatch{e.processId,n,{e}},"host"));
    }
    auto groups=aggregateTrace(m);CHECK(groups.size()==8);std::set<std::string> referenced;
    for(const auto& a:groups) { CHECK(a.count==1);referenced.insert(a.eventIds.begin(),a.eventIds.end()); }
    CHECK(referenced.size()==m.events().size());
}
TEST_CASE("TR-017 conflicting duplicate never adds raw or aggregate count") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));auto e=event();
    REQUIRE_FALSE(m.accept(EventBatch{e.processId,1,{e}},"first"));e.observedAt="different";
    auto error=m.accept(EventBatch{e.processId,2,{e}},"later");REQUIRE(error.has_value());
    CHECK(error->code==FailureCode::protocol_error);CHECK(m.events().size()==1);
    CHECK(aggregateTrace(m).front().count==1);CHECK(m.events().front().receivedAt=="first");
}
TEST_CASE("TR-013 alias ambiguity and loss remain visible in aggregates") {
    auto b=binding();b.api.reset();b.apiCandidates={"alias_a","alias_b"};b.bindingId=bindingId(request().sessionId,b);
    auto m=model();prepare(m,{b});REQUIRE_FALSE(m.accept(opened(b),"open"));auto e=event(b);e.timezoneContext=TimezoneContext::unknown;
    REQUIRE_FALSE(m.accept(EventBatch{e.processId,1,{e}},"host"));closeWindow(m,b,"1","1");
    REQUIRE_FALSE(m.accept(Loss{e.processId,1,false,0,{}},"loss"));m.finish(CleanupStatus::complete);
    auto a=aggregateTrace(m);REQUIRE(a.size()==1);CHECK_FALSE(a[0].api.has_value());CHECK(a[0].apiCandidates==b.apiCandidates);
    CHECK(a[0].timezoneContext==TimezoneContext::unknown);CHECK(a[0].coverageStatus==AggregateCoverage::partial);
    CHECK(a[0].count==1);
}
TEST_CASE("TR-004 TEST_SEAM bounded interface start poll stop close cancel") {
    FakeBackend backend;auto r=request();auto started=backend.start(r);REQUIRE(std::holds_alternative<SessionHandle>(started));auto h=std::get<SessionHandle>(started);
    CHECK(std::holds_alternative<TraceFailure>(backend.start(r)));
    backend.enqueue(AttachAttemptStarted{identity().processId});backend.enqueue(Ready{identity().processId,true,{binding()}});
    CHECK(backend.poll(h,1,0).size()==1);CHECK(backend.poll(h,256,50).size()==1);CHECK(backend.poll(h,256,0).empty());
    CHECK(std::holds_alternative<TraceFailure>(backend.poll(h,0,0).front()));CHECK(std::holds_alternative<TraceFailure>(backend.poll(h,1,51).front()));
    backend.requestStop(h,StopReason::cancelled);backend.requestStop(h,StopReason::cancelled);
    CHECK(backend.close(h,3000).status==CleanupStatus::complete);CHECK(backend.close(h,0).status==CleanupStatus::complete);
    CHECK(backend.stopCalls==1);CHECK(backend.closeCalls==1);
    auto newer=std::get<SessionHandle>(backend.start(r));CHECK(newer!=h);CHECK(backend.close(h,0).status==CleanupStatus::unconfirmed);
    CHECK(backend.poll(newer,1,0).empty());CHECK(backend.close(newer,0).status==CleanupStatus::complete);
}
TEST_CASE("TR-004 request rejects malformed identities profiles budgets and scope") {
    auto r=request();CHECK_FALSE(validateRequest(r));
    SUBCASE("nonce"){r.nonce="x";} SUBCASE("session"){r.sessionId="trace:other";}
    SUBCASE("PID"){r.targets[0].pid=0;} SUBCASE("ticks leading zero"){r.targets[0].creationTimeTicks="0123";}
    SUBCASE("ticks overflow"){r.targets[0].creationTimeTicks="18446744073709551616";}
    SUBCASE("invalid UTF8"){r.targets[0].path=std::string(1,static_cast<char>(0xff));}
    SUBCASE("arbitrary profile"){r.profile="script";} SUBCASE("event budget"){r.limits.maxEvents=20001;}
    SUBCASE("root scope"){r.targets.push_back(identity(43));} SUBCASE("evidence"){r.targets[0].processEvidenceId="r:made-up";}
    CHECK(validateRequest(r).has_value());
    CHECK(codeName(FailureCode::backend_policy_rejected)=="BACKEND_POLICY_REJECTED");
}
TEST_CASE("TR-004 ready initial and late registration precede references") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"host2"));
    auto late=binding(0,"GetTimeZoneInformation");
    CHECK(m.accept(EventBatch{identity().processId,1,{event(late)}},"host3").has_value());CHECK(m.events().empty());
    CHECK(m.accept(opened(late),"host4").has_value());
    REQUIRE_FALSE(m.accept(BindingRegistered{late.processId,late},"host5"));REQUIRE_FALSE(m.accept(opened(late),"host6"));
    REQUIRE_FALSE(m.accept(EventBatch{late.processId,2,{event(late)}},"host7"));CHECK(m.events().size()==1);
    CHECK(m.accept(Ready{late.processId,true,{late}},"host8").has_value());
    CHECK(m.status()==SessionStatus::partial);
}
TEST_CASE("TR-004 registration identity and immutable fields cannot be overwritten") {
    auto m=model();prepare(m);auto b=binding();
    REQUIRE_FALSE(m.accept(BindingRegistered{b.processId,b},"host2"));
    SUBCASE("different stable field"){b.exportModule="other.dll";}
    SUBCASE("wrong evidence"){b.processEvidenceId="r:"+std::string(64,'c');}
    SUBCASE("wrong ID"){b.bindingId="tb:unknown";}
    SUBCASE("new generation while old live"){b=binding(1);}
    CHECK(m.accept(BindingRegistered{b.processId,b},"host3").has_value());CHECK(m.bindings().size()==1);
    CHECK(m.bindings().begin()->second.registration==binding());
}
TEST_CASE("TR-034 normalized unload reload retains generations and rejects late old events") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"host2"));
    auto e=event();REQUIRE_FALSE(m.accept(EventBatch{e.processId,1,{e}},"first"));closeWindow(m,binding(),"1","1");
    REQUIRE_FALSE(m.accept(EventBatch{e.processId,2,{e}},"later"));CHECK(m.events().front().receivedAt=="first");
    CHECK(m.accept(EventBatch{e.processId,3,{event(binding(),2)}},"host3").has_value());
    auto b=binding(1);REQUIRE_FALSE(m.accept(BindingRegistered{b.processId,b},"host4"));REQUIRE_FALSE(m.accept(opened(b),"host5"));
    REQUIRE_FALSE(m.accept(EventBatch{b.processId,4,{event(b,2)}},"host6"));CHECK(m.bindings().size()==2);CHECK(m.events().size()==2);
    CHECK(m.bindings().at(binding().bindingId).terminal);
}
TEST_CASE("TR-007 TR-034 initially missing UCRT has no window and permits a new late registration") {
    auto missing=binding(0,"_localtime64");missing.apiModule="ucrtbase.dll";
    missing.exportModule.reset();missing.exportModulePath.reset();
    missing.implementationModule.reset();missing.implementationModulePath.reset();missing.address.reset();
    missing.resolution=Resolution::unresolved;missing.bindingId=bindingId(request().sessionId,missing);
    auto m=model();prepare(m,{binding(),missing});
    REQUIRE(m.bindings().at(missing.bindingId).windows.empty());
    CHECK(m.bindings().at(missing.bindingId).status==BindingStatus::unavailable);
    CHECK(m.bindings().at(missing.bindingId).terminal);
    CHECK(m.accept(opened(missing),"false-window").has_value());
    CHECK(m.accept(EventBatch{missing.processId,1,{event(missing)}},"false-event").has_value());
    auto loaded=binding(1,"_localtime64");loaded.apiModule="ucrtbase.dll";
    loaded.exportModule="ucrtbase.dll";loaded.exportModulePath="C:\\Windows\\System32\\ucrtbase.dll";
    loaded.implementationModule=loaded.exportModule;loaded.implementationModulePath=loaded.exportModulePath;
    loaded.bindingId=bindingId(request().sessionId,loaded);
    REQUIRE(loaded.bindingId!=missing.bindingId);
    SUBCASE("generation cannot restart at zero") {
        loaded.generation=0;loaded.bindingId=bindingId(request().sessionId,loaded);
        CHECK(m.accept(BindingRegistered{loaded.processId,loaded},"bad-generation").has_value());
    }
    SUBCASE("late load then unload and reload") {
        CHECK(m.accept(opened(loaded),"before-registration").has_value());
        REQUIRE_FALSE(m.accept(BindingRegistered{loaded.processId,loaded},"accepted-registration"));
        REQUIRE_FALSE(m.accept(opened(loaded),"after-ACK"));
        REQUIRE_FALSE(m.accept(EventBatch{loaded.processId,2,{event(loaded)}},"event"));
        closeWindow(m,loaded,"1","1");
        CHECK(m.accept(opened(loaded),"reopen-old").has_value());
        CHECK(m.accept(EventBatch{loaded.processId,3,{event(loaded,2)}},"late-old").has_value());
        auto reloaded=loaded;reloaded.generation=2;reloaded.bindingId=bindingId(request().sessionId,reloaded);
        REQUIRE_FALSE(m.accept(BindingRegistered{reloaded.processId,reloaded},"reload-registration"));
        REQUIRE_FALSE(m.accept(opened(reloaded),"reload-ACK"));
        REQUIRE_FALSE(m.accept(EventBatch{reloaded.processId,4,{event(reloaded,2)}},"reload-event"));
        CHECK(m.bindings().size()==4);CHECK(m.events().size()==2);
        CHECK(m.bindings().at(missing.bindingId).windows.empty());
        CHECK(m.bindings().at(missing.bindingId).registration==missing);
    }
}
TEST_CASE("TR-017 normalized event dedup freezes receivedAt and detects semantic conflict") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"host2"));auto e=event();
    REQUIRE_FALSE(m.accept(EventBatch{e.processId,1,{e}},"first"));
    REQUIRE_FALSE(m.accept(EventBatch{e.processId,8,{e}},"second")); // Already decoded test seam, not wire replay.
    REQUIRE(m.events().size()==1);CHECK(m.events().front().receivedAt=="first");
    e.tid++;auto rejected=m.accept(EventBatch{e.processId,9,{e}},"third");REQUIRE(rejected);CHECK(rejected->code==FailureCode::protocol_error);CHECK(m.events().size()==1);
}
TEST_CASE("TR-039 normalized cross-reference mismatches never create events") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"host2"));auto e=event();
    SUBCASE("session"){e.sessionId="other";} SUBCASE("process"){e.processId="p:999:123";}
    SUBCASE("module"){e.implementationModule="other.dll";} SUBCASE("evidence"){e.processEvidenceId="r:unknown";}
    SUBCASE("backend"){e.provenance.backendDescriptorId="backend:other";} SUBCASE("sequence"){e.sequence="01";}
    SUBCASE("caller"){e.callerModule.reset();} SUBCASE("binding"){e.bindingId="tb:unknown";}
    CHECK(m.accept(EventBatch{identity().processId,1,{e}},"first").has_value());CHECK(m.events().empty());
}
TEST_CASE("TR-004 zero-event complete window, cancellation and unconfirmed close") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"host2"));
    SUBCASE("complete zero events"){closeWindow(m,binding());m.requestStop(StopReason::duration_elapsed);m.finish(CleanupStatus::complete);CHECK(m.status()==SessionStatus::complete);CHECK(m.targets()[0].status==TargetStatus::recorded);}
    SUBCASE("cancel"){m.requestStop(StopReason::cancelled);m.requestStop(StopReason::cancelled);m.finish(CleanupStatus::unconfirmed);CHECK(m.status()==SessionStatus::partial);CHECK(m.targets()[0].status==TargetStatus::partial);}
    SUBCASE("missing window close"){m.finish(CleanupStatus::complete);CHECK(m.status()==SessionStatus::partial);}
    m.finish(CleanupStatus::complete);CHECK(m.lifecycle()==Lifecycle::closed);
}
TEST_CASE("TR-004 fixed candidates are independent of notices and cancelled queue is excluded") {
    auto r=request();r.scope=Scope::existing_tree;r.targets.push_back(identity(43));const auto expectedC=r.targets;
    SessionModel m(r,expectedC,FakeBackend{}.describe());
    CHECK(m.accept(AttachAttemptStarted{identity(44).processId},"late-child").has_value());
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{identity().processId},"host0"));m.requestStop(StopReason::cancelled);m.finish(CleanupStatus::complete);
    REQUIRE(m.targets().size()==1);REQUIRE(m.excluded().size()==1);CHECK(m.targets()[0].identity==expectedC[0]);CHECK(m.excluded()[0].identity==expectedC[1]);
    CHECK(m.excluded()[0].reasonCode==FailureCode::trace_cancelled);CHECK(m.status()==SessionStatus::failed);
}
TEST_CASE("TR-004 identity failure is not attach denial") {
    auto m=model();auto id=identity().processId;
    CHECK(m.accept(TraceFailure{FailureCode::attach_denied,Stage::attach,id,{},{},"controlled denial"},"host0").has_value());
    CHECK(m.targets().empty());CHECK(m.excluded().size()==1);
}
TEST_CASE("TR-004 frozen budget never refills failed attempts") {
    auto r=request();r.scope=Scope::existing_tree;std::vector<TargetIdentity> expectedC;
    for (unsigned pid=42;pid<59;++pid) expectedC.push_back(identity(pid));
    r.targets.assign(expectedC.begin(),expectedC.begin()+16);SessionModel m(r,expectedC,FakeBackend{}.describe());
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{expectedC[0].processId},"host0"));
    REQUIRE_FALSE(m.accept(TraceFailure{FailureCode::attach_denied,Stage::attach,expectedC[0].processId,{},{},"controlled denial after attempt"},"host1"));
    CHECK(m.accept(AttachAttemptStarted{expectedC[16].processId},"host2").has_value());
    m.requestStop(StopReason::cancelled);m.finish(CleanupStatus::complete);
    std::set<std::string> actual;
    for (const auto& t:m.targets()) CHECK(actual.insert(t.identity.processId).second);
    for (const auto& t:m.excluded()) CHECK(actual.insert(t.identity.processId).second);
    for (const auto& t:expectedC) CHECK(actual.count(t.processId)==1);
    CHECK(actual.size()==expectedC.size());CHECK(m.excluded().back().reasonCode==FailureCode::process_budget);
}
TEST_CASE("TR-004 rejected ready leaves no registrations and requires one start ACK") {
    auto beforeAttempt=model();auto b=binding();CHECK(beforeAttempt.accept(Ready{b.processId,true,{b}},"host0").has_value());
    CHECK(beforeAttempt.targets().empty());CHECK(beforeAttempt.bindings().empty());
    auto m=model();
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{b.processId},"host1"));auto bad=binding(0,"GetTimeZoneInformation");bad.processEvidenceId="r:wrong";
    CHECK(m.accept(Ready{b.processId,true,{b,bad}},"host2").has_value());CHECK(m.bindings().empty());
    REQUIRE_FALSE(m.accept(Ready{b.processId,true,{b}},"host3"));
    CHECK(m.accept(opened(),"before-barrier").has_value());CHECK(m.events().empty());
    REQUIRE_FALSE(m.startRecording({b.processId}));CHECK(m.startRecording({b.processId}).has_value());
}
TEST_CASE("TR-004 loss and all normalized lifecycle notices through FakeBackend") {
    auto m=model();FakeBackend backend;auto h=std::get<SessionHandle>(backend.start(request()));auto id=identity().processId;
    backend.enqueue(AttachAttemptStarted{id});backend.enqueue(Ready{id,true,{binding()}});
    for (const auto& notice:backend.poll(h,256,0)) REQUIRE_FALSE(m.accept(notice,"host0"));
    REQUIRE_FALSE(m.startRecording({id}));backend.enqueue(opened());backend.enqueue(EventBatch{id,3,{event()}});
    backend.enqueue(Loss{id,2,true,1,{FailureCode::ipc_error}});backend.enqueue(ProcessStopped{id,FailureCode::process_exited});
    backend.enqueue(SessionStopped{CleanupStatus::unconfirmed,"backend_error"});
    for (const auto& notice:backend.poll(h,256,0)) REQUIRE_FALSE(m.accept(notice,"host1"));
    REQUIRE(m.losses().size()==1);CHECK(m.losses()[0].droppedKnown==2);CHECK(m.losses()[0].internalSuppressed==1);
    CHECK(m.events().size()==1);CHECK(m.status()==SessionStatus::partial);CHECK(m.lifecycle()==Lifecycle::closed);
}
TEST_CASE("N2 REAL_OS own Observer lease shares handle across cycles and preserves revision3") {
    ObserveOptions options;options.pid=GetCurrentProcessId();options.cycles=2;options.intervalMs=0;
    IdentityLeases leases;auto result=observeWithLeases(options,leases);REQUIRE(result.exitCode==0);REQUIRE(leases.size()==2);
    CHECK(leases[0].identity==leases[1].identity);CHECK(leases[0].cycle==0);CHECK(leases[1].cycle==1);
    for (std::size_t i=0;i<leases.size();++i) {CHECK(leases[i].processEvidenceId==result.report["runtimeObservation"]["processes"][i]["evidenceId"].get<std::string>());CHECK_NOTHROW(verifyIdentityLease(*leases[i].identity));}
    CHECK(result.report["schemaRevision"]==3);CHECK_FALSE(result.report.contains("trace"));
    auto held=leases[0].identity;options.pid=MAXDWORD;CHECK(observeWithLeases(options,leases).exitCode==7);CHECK(leases.empty());CHECK_NOTHROW(verifyIdentityLease(*held));
}
TEST_CASE("N7 real normalized acceptance drives only initial barrier; unavailable/dynamic/duplicate keep semantics") {
    auto initial=binding();auto missing=binding(0,"_localtime64");missing.apiModule="ucrtbase.dll";
    missing.exportModule.reset();missing.exportModulePath.reset();missing.implementationModule.reset();missing.implementationModulePath.reset();missing.address.reset();
    missing.resolution=Resolution::unresolved;missing.bindingId=bindingId(request().sessionId,missing);
    auto m=model();prepare(m,{initial,missing});InitialCoverageBarrier barrier;
    barrier.initialAccepted(initial.processId,{initial.bindingId});
    REQUIRE(m.bindings().at(missing.bindingId).windows.empty());CHECK_FALSE(barrier.complete({initial.processId}));
    auto late=binding(0,"GetTimeZoneInformation");late.address="0x0000000055550100";late.bindingId=bindingId(request().sessionId,late);
    REQUIRE_FALSE(m.accept(BindingRegistered{late.processId,late},"host-late"));
    REQUIRE_FALSE(m.accept(opened(late),"host-late-window"));barrier.windowAccepted(late.processId,late.bindingId,true);
    CHECK_FALSE(barrier.complete({initial.processId}));
    REQUIRE_FALSE(m.accept(opened(initial),"host-initial-window"));barrier.windowAccepted(initial.processId,initial.bindingId,true);
    REQUIRE(barrier.complete({initial.processId}));
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    TraceHostDeadlines clock;const DeadlineClock::time_point epoch{};clock.barrierEstablished(epoch);
    const auto duplicate=m.accept(opened(initial),"duplicate-opening");REQUIRE(duplicate.has_value());CHECK(duplicate->code==FailureCode::protocol_error);
    // Rejected coverage never reaches barrier bookkeeping; existing facts/epoch persist.
    CHECK(m.bindings().at(initial.bindingId).windows.size()==1);CHECK(clock.durationDue(epoch+milliseconds(5000),5000));
    CHECK(m.bindings().at(missing.bindingId).windows.empty());
}
TEST_CASE("N7 failure finalization preserves real cause, accepted facts and frozen partition") {
    auto r=request();r.scope=Scope::existing_tree;std::vector<TargetIdentity> c;
    for(unsigned pid=42;pid<60;++pid)c.push_back(identity(pid));
    r.targets.assign(c.begin(),c.begin()+16);SessionModel m(r,c,FakeBackend{}.describe());
    bool allFail=false,someFail=false,unattempted=false,unconfirmed=false;
    SUBCASE("A sixteen success with C18 remains partial due only budget"){}
    SUBCASE("B failed prefix target with real windows on remaining ready targets"){someFail=true;}
    SUBCASE("C all attempted failed"){allFail=true;}
    SUBCASE("D unattempted cancelled queue"){unattempted=true;}
    SUBCASE("F missing shutdown notice unconfirmed terminal"){unconfirmed=true;}
    const auto count=unattempted?4u:16u;
    std::vector<BindingRegistration> bs;std::vector<std::string> ready;
    for(unsigned i=0;i<count;++i) {
        REQUIRE_FALSE(m.accept(AttachAttemptStarted{c[i].processId},"actual-attempt"));
        if(allFail || (someFail && i==1)) {REQUIRE_FALSE(m.accept(TraceFailure{FailureCode::trace_timeout,Stage::attach,c[i].processId,{},{},"actual timeout"},"failure"));continue;}
        auto b=binding();b.processId=c[i].processId;b.bindingId=bindingId(r.sessionId,b);
        REQUIRE_FALSE(m.accept(Ready{c[i].processId,true,{b}},"actual-ready"));bs.push_back(b);ready.push_back(c[i].processId);
    }
    if(!ready.empty()) {
        REQUIRE_FALSE(m.startRecording(ready));
        for(const auto& b:bs)REQUIRE_FALSE(m.accept(opened(b),"actual-open"));
        // An accepted event is preserved even when cleanup has no close evidence.
        REQUIRE_FALSE(m.accept(EventBatch{c[0].processId,1,{event(bs[0])}},"first-successful-receive"));
        if(!unconfirmed)for(const auto& b:bs)closeWindow(m,b,b.processId==c[0].processId?std::optional<std::string>("1"):std::nullopt,b.processId==c[0].processId?std::optional<std::string>("1"):std::nullopt);
    }
    if(unattempted)m.requestStop(StopReason::cancelled);
    else if(unconfirmed){REQUIRE_FALSE(retainDriverFailure(m,"worker response timeout","actual-driver-error"));m.requestStop(StopReason::backend_error);}
    else m.requestStop(StopReason::duration_elapsed);
    m.finish(unconfirmed?CleanupStatus::unconfirmed:CleanupStatus::complete);
    REQUIRE(m.lifecycle()==Lifecycle::closed);CHECK(m.targets().size()==count);CHECK(m.excluded().size()==18-count);
    CHECK(m.status()==(allFail?SessionStatus::failed:SessionStatus::partial));
    std::set<std::string> ids;
    for(const auto& t:m.targets()){CHECK(ids.insert(t.identity.processId).second);CHECK(t.status==(allFail || (someFail && t.identity.pid==43)?TargetStatus::failed:unconfirmed || unattempted?TargetStatus::partial:TargetStatus::recorded));}
    for(const auto& e:m.excluded()){CHECK(ids.insert(e.identity.processId).second);CHECK(e.reasonCode==(e.identity.pid>=58?FailureCode::process_budget:FailureCode::trace_cancelled));}
    CHECK(ids.size()==18);CHECK(m.events().size()==(allFail?0:1));
    if(unconfirmed){CHECK(m.events()[0].receivedAt=="first-successful-receive");CHECK_FALSE(m.bindings().at(bs[0].bindingId).windows[0].activeUntil);CHECK(m.diagnostics()[0].code==FailureCode::trace_timeout);}
    const auto before=m.targets();m.finish(CleanupStatus::complete);CHECK(m.targets().size()==before.size());
    CHECK(m.accept(Ready{c[0].processId,true,{}},"late-ready").has_value());
    CHECK(m.accept(AttachAttemptStarted{c[16].processId},"refill").has_value());CHECK(m.targets().size()==count);
}
TEST_CASE("N7 first transport failure cause is not overwritten by stop or cleanup") {
    auto r=request();r.scope=Scope::existing_tree;r.targets.push_back(identity(43));SessionModel m(r,r.targets,FakeBackend{}.describe());
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{identity().processId},"attempt"));
    REQUIRE_FALSE(retainDriverFailure(m,"worker response timeout","timeout"));
    m.requestStop(StopReason::backend_error);m.finish(CleanupStatus::unconfirmed);
    REQUIRE(m.excluded().size()==1);CHECK(m.excluded()[0].reasonCode==FailureCode::trace_timeout);
    CHECK(m.targets()[0].status==TargetStatus::failed);CHECK(m.events().empty());CHECK(m.bindings().empty());
    CHECK(m.lifecycle()==Lifecycle::closed);CHECK(m.diagnostics()[0].message=="worker response timeout");
    REQUIRE_FALSE(retainDriverFailure(m,"IPC read closed: late","late"));CHECK(m.diagnostics().size()==1);
}
TEST_CASE("N8 TR-035 actual transport failure preserves prefix and nullable unknown loss") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,1,{event()}},"first-receipt"));
    REQUIRE_FALSE(m.accept(Loss{identity().processId,2,false,1,{FailureCode::trace_budget_exceeded}},"known-prefix"));
    std::string cause="IPC read closed: actual held-worker observation";
    SUBCASE("protocol"){cause="PROTOCOL_ERROR: invalid UTF8/JSON";}
    REQUIRE_FALSE(retainDriverFailure(m,cause,"failure-time"));
    REQUIRE(m.losses().size()==2);CHECK(m.losses()[0].droppedKnown==2);
    CHECK_FALSE(m.losses()[1].droppedKnown);CHECK(m.losses()[1].lossUnknown);
    CHECK(m.events().size()==1);CHECK(m.events()[0].receivedAt=="first-receipt");
    m.requestStop(StopReason::backend_error);m.finish(CleanupStatus::unconfirmed);
    CHECK(m.status()==SessionStatus::partial);CHECK(m.lifecycle()==Lifecycle::closed);
    CHECK(m.targets()[0].status==TargetStatus::partial);
    CHECK(m.diagnostics()[0].message==cause);
}
TEST_CASE("N8 transport error before recording never invents loss or windows") {
    auto m=model();REQUIRE_FALSE(retainDriverFailure(m,"PROTOCOL_ERROR: frame length","failure"));
    CHECK(m.losses().empty());CHECK(m.bindings().empty());CHECK(m.events().empty());
    m.requestStop(StopReason::backend_error);m.finish(CleanupStatus::unconfirmed);
    CHECK(m.status()==SessionStatus::failed);
}
TEST_CASE("N8 gap after start authorization before first window has unknown loss without fake coverage") {
    auto m=model();prepare(m);
    REQUIRE_FALSE(retainDriverFailure(m,"PROTOCOL_ERROR: invalid envelope/sequence","failure"));
    REQUIRE(m.losses().size()==1);CHECK_FALSE(m.losses()[0].droppedKnown);CHECK(m.losses()[0].lossUnknown);
    CHECK(m.bindings().at(binding().bindingId).windows.empty());CHECK(m.events().empty());
}
TEST_CASE("N8 TR-037 raw count/UTF8 cap preserves prefix and counts proved refusal") {
    auto r=request();r.limits.maxEvents=1;SessionModel m(r,r.targets,FakeBackend{}.describe());
    prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,1,{event()}},"first"));
    const auto error=m.accept(EventBatch{identity().processId,2,{event(binding(),2)}},"later");
    REQUIRE(error);CHECK(error->code==FailureCode::trace_budget_exceeded);CHECK(m.events().size()==1);
    REQUIRE(m.losses().size()==1);CHECK(m.losses()[0].droppedKnown==1);CHECK(m.losses()[0].lossUnknown);
    CHECK(m.events()[0].receivedAt=="first");CHECK(m.lifecycle()==Lifecycle::stopping);
    CHECK_FALSE(m.accept(EventBatch{identity().processId,3,{event()}},"duplicate"));CHECK(m.events().size()==1);
    auto oversized=model();prepare(oversized);REQUIRE_FALSE(oversized.accept(opened(),"open"));
    auto e=event();e.callerModulePath=std::string(16384,'x');
    const auto bytesError=oversized.accept(EventBatch{e.processId,1,{e}},"host");
    REQUIRE(bytesError);CHECK(bytesError->code==FailureCode::trace_budget_exceeded);CHECK(oversized.events().empty());
    auto invalid=model();prepare(invalid);REQUIRE_FALSE(invalid.accept(opened(),"open"));
    e=event();e.callerModulePath=std::string(1,static_cast<char>(static_cast<unsigned char>(255)));
    const auto utf8Error=invalid.accept(EventBatch{e.processId,1,{e}},"host");
    REQUIRE(utf8Error);CHECK(utf8Error->code==FailureCode::protocol_error);CHECK(invalid.events().empty());
}
TEST_CASE("N8 TR-034 scoped hook failure leaves other bindings usable without fake windows") {
    auto a=binding(),b=binding(0,"GetTimeZoneInformation");auto m=model();prepare(m,{a,b});
    InitialCoverageBarrier barrier;barrier.initialAccepted(a.processId,{a.bindingId,b.bindingId});
    REQUIRE_FALSE(m.accept(TraceFailure{FailureCode::hook_install_failed,Stage::hook,a.processId,a.bindingId,{},"actual failed listener"},"failure"));
    barrier.bindingFailed(a.processId,a.bindingId);CHECK_FALSE(barrier.complete({a.processId}));
    CHECK(m.bindings().at(a.bindingId).windows.empty());CHECK(m.bindings().at(a.bindingId).status==BindingStatus::failed);
    REQUIRE_FALSE(m.accept(opened(b),"real-window"));barrier.windowAccepted(b.processId,b.bindingId,true);
    CHECK(barrier.complete({b.processId}));REQUIRE_FALSE(m.accept(EventBatch{b.processId,1,{event(b)}},"real-event"));
    CHECK(m.accept(EventBatch{a.processId,2,{event(a,2)}},"failed-binding-event").has_value());
    closeWindow(m,b,"1","1");m.requestStop(StopReason::duration_elapsed);m.finish(CleanupStatus::complete);
    CHECK(m.status()==SessionStatus::partial);CHECK(m.targets()[0].status==TargetStatus::partial);CHECK(m.events().size()==1);
    auto all=model();prepare(all,{a,b});
    for(const auto& failed:{a,b})REQUIRE_FALSE(all.accept(TraceFailure{FailureCode::hook_install_failed,Stage::hook,failed.processId,failed.bindingId,{},"actual all hook failure"},"failure"));
    all.requestStop(StopReason::backend_error);all.finish(CleanupStatus::complete);
    CHECK(all.status()==SessionStatus::failed);CHECK(all.events().empty());
    for(const auto& [id,state]:all.bindings()){CHECK(state.windows.empty());CHECK(state.status==BindingStatus::failed);}
}
TEST_CASE("N8 TR-033 unsupported architecture model rejects trace without guessing or attempts") {
    auto r=request();r.targets[0].runtimeArchitecture=Architecture::unsupported;
    const auto prior=r.targets;SessionModel m(r,prior,FakeBackend{}.describe());
    REQUIRE_FALSE(m.accept(TraceFailure{FailureCode::architecture_unsupported,Stage::prepare,r.rootProcessId,{},{},"unsupported model input"},"preflight"));
    m.requestStop(StopReason::backend_error);m.finish(CleanupStatus::complete);
    CHECK(m.targets().empty());REQUIRE(m.excluded().size()==1);
    CHECK(m.excluded()[0].identity==prior[0]);CHECK(m.excluded()[0].reasonCode==FailureCode::architecture_unsupported);
    CHECK(m.events().empty());CHECK(m.bindings().empty());CHECK(m.status()==SessionStatus::failed);
}
TEST_CASE("N8 TR-037 binding64 cap includes prior generations, exact duplicate costs nothing") {
    auto m=model();prepare(m);std::vector<BindingRegistration> registered{binding()};
    for(unsigned i=1;i<64;++i) {
        auto b=binding(0,"fixed-model-case-"+std::to_string(i));
        REQUIRE_FALSE(m.accept(BindingRegistered{b.processId,b},"registration"));registered.push_back(b);
    }
    REQUIRE(m.bindings().size()==64);const auto before=m.normalizedBufferBytes();
    REQUIRE_FALSE(m.accept(BindingRegistered{registered.back().processId,registered.back()},"duplicate"));
    CHECK(m.normalizedBufferBytes()==before);
    auto denied=binding(0,"model-case-65");const auto error=m.accept(BindingRegistered{denied.processId,denied},"over-limit");
    REQUIRE(error);CHECK(error->code==FailureCode::trace_budget_exceeded);CHECK(m.bindings().size()==64);
    CHECK(m.lifecycle()==Lifecycle::stopping);CHECK(m.events().empty());
}
TEST_CASE("N8 TR-037 normalized owned-buffer upper charge rejects before32MiB and preserves earlier bindings") {
    auto r=request();r.scope=Scope::existing_tree;r.targets.clear();
    for(unsigned i=0;i<16;++i)r.targets.push_back(identity(42+i));r.rootProcessId=r.targets[0].processId;
    SessionModel m(r,r.targets,FakeBackend{}.describe());std::vector<std::string> ready;
    for(const auto& t:r.targets){REQUIRE_FALSE(m.accept(AttachAttemptStarted{t.processId},"attempt"));REQUIRE_FALSE(m.accept(Ready{t.processId,true,{}},"ready"));ready.push_back(t.processId);}
    REQUIRE_FALSE(m.startRecording(ready));bool stopped=false;
    for(const auto& t:r.targets) {
        for(unsigned i=0;i<64;++i) {
            auto b=binding(0,"model-memory-"+std::to_string(i));b.processId=t.processId;
            b.exportModulePath=std::string(8192,'x');b.implementationModulePath=std::string(8192,'y');
            for(unsigned hop=0;hop<8;++hop)b.forwarderChain.push_back({std::string(512,'m'),std::string(512,'s'),std::string(512,'f')});
            b.bindingId=bindingId(r.sessionId,b);
            const auto error=m.accept(BindingRegistered{t.processId,b},"registration");
            if(error){CHECK(error->code==FailureCode::trace_budget_exceeded);stopped=true;break;}
            CHECK(m.normalizedBufferBytes()<32*1024*1024);
        }
        if(stopped)break;
    }
    CHECK(stopped);CHECK_FALSE(m.bindings().empty());CHECK(m.normalizedBufferBytes()<32*1024*1024);
    CHECK(m.events().empty());CHECK(m.lifecycle()==Lifecycle::stopping);
}
