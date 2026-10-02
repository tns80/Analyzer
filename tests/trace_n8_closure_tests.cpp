// TEST_ONLY supplement. Reuses existing normalized helpers and the current core;
// no target launch/attach and no alternate model or report serializer.
#include "trace_tests.cpp"
#include "trace_raw_bytes.h"
#include "trace_identity.h"
#include "trace_failure_report.h"
#include "trace_group_host.h"

TEST_CASE("N8 closure actual contained worker terminal drives failure producer and immutable prior report") {
    // Unsupported-architecture MODEL INPUT; real own identity/lease/pipe/worker/
    // Job/ACK/stop/terminal. No fake normalized notices, target attach or N9 CLI.
    wchar_t image[32768];const auto length=GetModuleFileNameW(nullptr,image,32768);
    REQUIRE(length>0);REQUIRE(length<32768);
    ObserveOptions options;options.pid=GetCurrentProcessId();options.exe=std::wstring(image,length);options.cycles=1;options.intervalMs=0;
    IdentityLeases leases;auto prior=observeWithLeases(options,leases);REQUIRE(prior.exitCode==0);
    const auto original=prior.report;
    auto frozen=freezeTraceSelection(prior,leases,Scope::root);
    REQUIRE(frozen.candidates.size()==1);REQUIRE(frozen.attemptQueue.size()==1);
    frozen.candidates[0].runtimeArchitecture=Architecture::unsupported;
    frozen.attemptQueue[0].runtimeArchitecture=Architecture::unsupported;
    const auto root=std::filesystem::path(__FILE__).parent_path().parent_path();
    const auto worker=root/"build/v0.3/n8-20261001/worker-default-08/analyzer-trace-worker.exe";
    const std::filesystem::path evidence=ANALYZER_N8_CLOSURE_EVIDENCE;
    std::filesystem::create_directories(evidence);
    workerclient::save(evidence/"prior-observer-static.json",original);
    TraceGroupHost group(std::move(frozen),Scope::root,worker.wstring(),evidence);
    CHECK_THROWS_AS(applyFinalTraceStatus(prior,group.model()),std::logic_error);
    CHECK(prior.report==original);
    group.prepare();group.run();const auto terminal=group.result();
    REQUIRE(group.model().lifecycle()==Lifecycle::closed);
    REQUIRE(group.model().status()==SessionStatus::failed);
    REQUIRE(terminal["traceStatus"]=="failed");REQUIRE(terminal["snapshotIsFinal"]==true);
    REQUIRE(terminal["workerExitCode"]==0);REQUIRE(terminal["cleanup"]["cleanupStatus"]=="complete");
    REQUIRE(terminal["targets"].empty());REQUIRE(terminal["excluded"].size()==1);
    CHECK(terminal["excluded"][0]["reasonCode"]=="ARCHITECTURE_UNSUPPORTED");
    CHECK(terminal["bindings"].empty());CHECK(terminal["events"].empty());
    applyFinalTraceStatus(prior,group.model());
    auto expected=original;expected["analysis"]["status"]="partial";
    CHECK(prior.report==expected);CHECK_FALSE(prior.report.contains("trace"));
    workerclient::save(evidence/"final-prior-report.json",prior.report);
    auto saved=terminal;saved["kind"]="TEST_SEAM_ACTUAL_WORKER_FAILURE_PRODUCER";
    saved["status"]="PASS";saved["targetAttach"]="NOT_RUN";saved["modelInput"]="unsupported architecture, own verified identity";
    saved["overallAnalysisStatus"]=prior.report["analysis"]["status"];
    saved["oldFactsUnchanged"]=prior.report==expected;
    saved["revision4CLI"]="NOT_RUN";workerclient::save(evidence/"result.json",saved);
}

TEST_CASE("N8 closure fail-open retains exact generated static runtime facts and honest overall status") {
    wchar_t image[32768];const auto length=GetModuleFileNameW(nullptr,image,32768);
    REQUIRE(length>0);REQUIRE(length<32768);
    ObserveOptions options;options.pid=GetCurrentProcessId();options.exe=std::wstring(image,length);options.cycles=1;options.intervalMs=0;
    IdentityLeases leases;auto original=observeWithLeases(options,leases);REQUIRE(original.exitCode==0);
    REQUIRE_FALSE(original.report["evidence"].empty());
    bool hasStatic=false,hasRuntime=false;
    for(const auto& e:original.report["evidence"]){hasStatic|=e.value("source","")=="static";hasRuntime|=e.value("source","")=="runtime";}
    REQUIRE(hasStatic);REQUIRE(hasRuntime);
    for(const auto status:{SessionStatus::failed,SessionStatus::partial}) {
        auto retained=original;applyTraceFailureStatus(retained,status);
        CHECK(retained.report["analysis"]["status"]=="partial");
        auto expected=original.report;expected["analysis"]["status"]="partial";
        CHECK(retained.report==expected);CHECK_FALSE(retained.report.contains("trace"));
        CHECK(retained.exitCode==original.exitCode);
    }
    // Actual fixed asset admission failure before a SessionModel/worker exists.
    // Do not invent an identity, normalized notification or backend success.
    const std::filesystem::path evidence=ANALYZER_N8_CLOSURE_EVIDENCE;
    const auto absent=evidence/"fixed-absent-worker.exe";
    REQUIRE_FALSE(std::filesystem::exists(absent));
    try {
        workerclient::requireFixedWorkerAsset(absent,ANALYZER_TRACE_EXPECTED_WORKER_HASH);
        FAIL("absent fixed worker passed admission");
    } catch(const std::runtime_error& actual) {
        const std::string cause=actual.what();
        REQUIRE(cause=="BACKEND_UNAVAILABLE: fixed worker asset unavailable");
        auto retained=original;applyTraceFailureStatus(retained,SessionStatus::failed);
        auto expected=original.report;expected["analysis"]["status"]="partial";
        CHECK(retained.report==expected);CHECK(retained.exitCode==original.exitCode);
        std::filesystem::create_directories(evidence);
        workerclient::save(evidence/"unavailable-producer.json",{
            {"kind","TEST_SEAM_ACTUAL_FIXED_ASSET_FAILURE_PRODUCER"},{"status","PASS"},
            {"actualError",cause},{"traceStatus","failed"},{"overallAnalysisStatus","partial"},
            {"priorReport",original.report},{"finalReport",retained.report},
            {"workerLaunched",false},{"targetAttach","NOT_RUN"},{"sessionModelCreated",false},
            {"revision4CLI","NOT_RUN"}});
    }
    options.exe.clear();options.pid=MAXDWORD;auto invalid=observeWithLeases(options,leases);
    REQUIRE(invalid.exitCode!=0);REQUIRE(invalid.report["evidence"].empty());
    const auto before=invalid.report;applyTraceFailureStatus(invalid,SessionStatus::failed);
    auto expected=before;expected["analysis"]["status"]="failed";
    CHECK(invalid.report==expected);CHECK(invalid.report["analysis"]["status"]=="failed");
    try{(void)currentTraceRoot(invalid,leases);FAIL("invalid PID returned a trace identity");}
    catch(const Error& actual) {
        const auto failure=finishTracePreflightFailure(invalid,actual);
        CHECK(failure.code==FailureCode::identity_unverified);CHECK(failure.stage==Stage::identity);
        CHECK_FALSE(failure.processId);CHECK_FALSE(failure.bindingId);
        CHECK(invalid.report==expected);
        const std::filesystem::path evidence=ANALYZER_N8_CLOSURE_EVIDENCE;
        std::filesystem::create_directories(evidence);
        workerclient::save(evidence/"invalid-preflight-producer.json",{
            {"kind","REAL_OS_INVALID_PID_EXISTING_FAILURE_PRODUCER"},{"status","PASS"},{"traceStatus","failed"},
            {"actualAttach","NOT_ATTEMPTED"},{"traceFailure",{{"code",codeName(failure.code)},{"message",failure.message},
                {"processId",nullptr},{"bindingId",nullptr}}},{"observer",invalid.report},{"revision4CLI","NOT_RUN"}});
    }
    CHECK_THROWS_AS(finishTracePreflightFailure(invalid,Error(7,"ATTACH_DENIED","attach","wrong preflight reason")),std::logic_error);
    // Counterexample: a pre-attempt identity failure is never attach denial.
    auto m=model();CHECK(m.accept(TraceFailure{FailureCode::attach_denied,Stage::attach,identity().processId,{},{},"identity query failure"},"preflight").has_value());
    CHECK(m.targets().empty());CHECK(m.events().empty());
    // N9 CLI/revision4 serialization remains NOT_RUN, not claimed here.
}

TEST_CASE("N8 closure cumulative compact raw16MiB stops while owned memory remains bounded") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    std::size_t compactBytes=2;unsigned acceptedCount=0;std::size_t refusedBytes=0;
    for(unsigned i=1;i<=20000;++i) {
        auto e=event(binding(),i);
        e.callerModule.reset();e.callerModulePath.reset();e.callerRva.reset();e.callerGeneration.reset();
        e.callerStatus=CallerStatus::unknown;
        // Legal diagnostic text with escaping makes raw byte charge distinct
        // from owned-buffer charge; never lower either production budget.
        e.callerReason=std::string(5800,'"');
        const auto bytes=rawEventValue({e,"receipt"}).dump().size();
        REQUIRE(bytes<=16*1024);
        const auto error=m.accept(EventBatch{identity().processId,i,{e}},"receipt");
        if(error) {
            REQUIRE(error->code==FailureCode::trace_budget_exceeded);
            refusedBytes=bytes;
            CHECK(compactBytes+1+bytes>16*1024*1024);
            CHECK(m.normalizedBufferBytes()<32*1024*1024);
            break;
        }
        compactBytes+=bytes+(acceptedCount?1:0);++acceptedCount;
    }
    REQUIRE(refusedBytes>0);CHECK(acceptedCount>4);CHECK(acceptedCount<20000);
    CHECK(compactBytes<=16*1024*1024);CHECK(m.events().size()==acceptedCount);
    REQUIRE(m.losses().size()==1);CHECK(m.losses()[0].droppedKnown==1);
    CHECK(m.losses()[0].lossUnknown);CHECK(m.lifecycle()==Lifecycle::stopping);
    for(const auto& e:m.events())CHECK(e.receivedAt=="receipt");
    CHECK(aggregateTrace(m)[0].count==acceptedCount);
    m.finish(CleanupStatus::unconfirmed);CHECK(m.status()==SessionStatus::partial);
    CHECK(m.events().size()==acceptedCount);CHECK(m.lifecycle()==Lifecycle::closed);
    const auto r=request();CHECK(r.limits.maxEvents==20000);CHECK_FALSE(validateRequest(r));
    auto tooMany=r;tooMany.limits.maxEvents=20001;CHECK(validateRequest(tooMany).has_value());
    std::cout<<"compactRawBytes="<<compactBytes<<" accepted="<<acceptedCount
             <<" refusedEventBytes="<<refusedBytes<<" normalizedBytes="<<m.normalizedBufferBytes()<<'\n';
}

TEST_CASE("N8 closure unknown Observer architecture bridges to unsupported without altering facts") {
    struct Reset {~Reset(){runtimeFaults()={};}} reset;
    runtimeFaults().unknownArchitecture=true;
    ObserveOptions options;options.pid=GetCurrentProcessId();options.cycles=1;options.intervalMs=0;
    IdentityLeases leases;const auto observed=observeWithLeases(options,leases);
    REQUIRE(observed.exitCode==0);const auto original=observed.report;
    REQUIRE_FALSE(leases.empty());CHECK(leases[0].identity->arch=="unknown");
    try{(void)currentTraceRoot(observed,leases);FAIL("unknown architecture was guessed");}
    catch(const Error& e){CHECK(e.code=="ARCHITECTURE_UNSUPPORTED");}
    try{(void)traceTargetFromObservation(observed.report,leases[0]);FAIL("unsupported lease authorized trace");}
    catch(const Error& e){CHECK(e.code=="ARCHITECTURE_UNSUPPORTED");}
    // ARM and unknown are explicit model inputs, not real ARM hardware claims.
    ProcessIdentityLease arm;HANDLE copy=INVALID_HANDLE_VALUE;
    REQUIRE(DuplicateHandle(GetCurrentProcess(),leases[0].identity->handle.h,GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS));
    arm.handle=Handle(copy);arm.pid=leases[0].identity->pid;arm.created=leases[0].identity->created;
    arm.path=leases[0].identity->path;arm.id=leases[0].identity->id;arm.arch="arm64";
    try{verifyIdentityLease(arm);FAIL("ARM lease authorized trace");}
    catch(const Error& e){CHECK(e.code=="ARCHITECTURE_UNSUPPORTED");}
    CHECK(observed.report==original);CHECK_FALSE(observed.report.contains("trace"));
}

TEST_CASE("N8 closure cancellation failure partition and unconfirmed terminal preserve facts") {
    auto r=request();r.scope=Scope::existing_tree;r.targets.push_back(identity(43));r.targets.push_back(identity(44));
    SessionModel m(r,r.targets,FakeBackend{}.describe());
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{identity().processId},"attempt1"));
    REQUIRE_FALSE(m.accept(Ready{identity().processId,true,{binding()}},"ready"));
    REQUIRE_FALSE(m.accept(AttachAttemptStarted{identity(43).processId},"attempt2"));
    REQUIRE_FALSE(m.accept(TraceFailure{FailureCode::trace_timeout,Stage::attach,identity(43).processId,{},{},"actual deadline"},"timeout"));
    REQUIRE_FALSE(m.startRecording({identity().processId}));REQUIRE_FALSE(m.accept(opened(),"open"));
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,1,{event()}},"first"));
    m.requestStop(StopReason::cancelled);m.finish(CleanupStatus::unconfirmed);
    REQUIRE(m.targets().size()==2);REQUIRE(m.excluded().size()==1);
    CHECK(m.targets()[0].status==TargetStatus::partial);CHECK(m.targets()[1].status==TargetStatus::failed);
    CHECK(m.excluded()[0].reasonCode==FailureCode::trace_cancelled);
    CHECK(m.diagnostics()[0].code==FailureCode::trace_timeout);
    CHECK(m.events().size()==1);CHECK(m.events()[0].receivedAt=="first");
    CHECK_FALSE(m.bindings().at(binding().bindingId).windows[0].activeUntil);
    CHECK(m.status()==SessionStatus::partial);CHECK(m.lifecycle()==Lifecycle::closed);
    ObserveOptions options;options.pid=GetCurrentProcessId();options.cycles=1;options.intervalMs=0;
    IdentityLeases leases;auto prior=observeWithLeases(options,leases);REQUIRE(prior.exitCode==0);
    const auto before=prior.report;applyFinalTraceStatus(prior,m);
    auto expected=before;expected["analysis"]["status"]="partial";
    CHECK(prior.report==expected);CHECK_FALSE(prior.report.contains("trace"));
    const std::filesystem::path evidence=ANALYZER_N8_CLOSURE_EVIDENCE;
    workerclient::save(evidence/"partial-producer.json",{
        {"kind","TEST_SEAM_EXISTING_MODEL_PARTIAL_FAILURE_PRODUCER"},{"status","PASS"},
        {"traceStatus","partial"},{"cleanupStatus","unconfirmed"},
        {"overallAnalysisStatus","partial"},{"priorReport",before},{"finalReport",prior.report},
        {"acceptedEventCount",m.events().size()},{"firstReceivedAt",m.events()[0].receivedAt},
        {"targetAttach","NOT_RUN"},{"normalizedModelInputs","TEST_SEAM"},{"revision4CLI","NOT_RUN"}});
    m.finish(CleanupStatus::complete);CHECK(m.targets()[0].status==TargetStatus::partial);
    CHECK(m.accept(Ready{identity(43).processId,true,{}},"late").has_value());
}
