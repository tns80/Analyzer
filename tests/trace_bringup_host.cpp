// Internal N3B controlled-fixture driver, not a public CLI or arbitrary backend.
// Links the unchanged N2 Observer and SessionModel. No Frida headers here.
#include "runtime.h"
#include "trace_model.h"
#include "trace_aggregate.h"
#include "trace_identity.h"
#include "trace_initial_barrier.h"
#include "trace_worker_client.h"
#include <bcrypt.h>
#include <psapi.h>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <set>
#include <thread>
using namespace analyzer;
using namespace analyzer::trace;
namespace {
using namespace analyzer::trace::workerclient;
}
int sessionRun(int argc, wchar_t** argv,const std::filesystem::path& evidence,bool observationOnly=false,bool inputsOnly=false,bool workerOnly=false) {
    // PID, exact fixture path, worker, evidence; only tests invoke this binary.
    std::size_t expectedEvents=1;
    std::string timezoneApi;bool timezoneMode=false,allowPartial=false,probeMode=false,delayProbeAck=false;unsigned duration=5;
    if(argc==6) {
        const std::wstring mode=argv[5];
        if(mode==L"--fixed-timing-17")expectedEvents=17;
        else if(mode==L"--caller-three")expectedEvents=3;
        else if(mode==L"--caller-threads")expectedEvents=40;
        else if(mode==L"--caller-reload")expectedEvents=2;
        else if(mode==L"--probe-smoke" || mode==L"--probe-lifecycle" || mode==L"--probe-seven" || mode==L"--probe-threads" || mode==L"--probe-ack-delay") {
            timezoneMode=true;allowPartial=true;probeMode=true;timezoneApi="AnalyzerN5LifecycleProbe";
            delayProbeAck=mode==L"--probe-ack-delay";
            expectedEvents=mode==L"--probe-seven"?14:mode==L"--probe-threads"?40:mode==L"--probe-smoke"?1:2;
        }
        else if(mode.starts_with(L"--timezone:")) {
            timezoneMode=true;
            const auto text=utf8(mode.substr(11));const auto first=text.find(':'),second=text.find(':',first+1);
            check(first!=std::string::npos && second!=std::string::npos,"timezone test mode");
            timezoneApi=text.substr(0,first);expectedEvents=std::stoul(text.substr(first+1,second-first-1));
            allowPartial=text.substr(second+1)=="late";
        } else return 2;
    } else if(argc!=5)return 2;
    std::filesystem::create_directories(evidence);
    Json result{{"kind","REAL_OS_CONTROLLED_FIXTURE"},{"status","FAIL"},{"realAttach","NOT_RUN"}};
    try {
        result["resourceStages"]["entry"]=resources(GetCurrentProcess());
        check(std::filesystem::path(argv[2]).filename()==(probeMode?L"trace_lifecycle_fixture.exe":timezoneMode?L"trace_timezone_fixture.exe":L"trace_fixture.exe"), "owned fixture required");
        ObserveOptions options; options.pid=static_cast<DWORD>(std::stoul(argv[1]));
        IdentityLeases leases;
        const auto observed=observeWithLeases(options,leases); save(evidence/"observer.json",observed.report);
        const auto selected=currentTraceRoot(observed,leases);
        const auto retained=selected.identity; const auto originalHandle=retained->handle.h;
        check(CompareStringOrdinal(retained->path.c_str(),-1,argv[2],-1,TRUE)==CSTR_EQUAL, "TARGET_IDENTITY_MISMATCH fixture path");
        check(retained->arch=="x64" || retained->arch=="x86", "ARCHITECTURE_UNSUPPORTED");
        verifyIdentityLease(*retained);
        result["resourceStages"]["afterObserver"]=resources(GetCurrentProcess());
        const auto target=traceTargetFromObservation(observed.report,selected);
        Json targetJson{{"processId",target.processId},{"pid",target.pid},{"creationTimeTicks",target.creationTimeTicks},{"path",target.path},
            {"runtimeArchitecture",retained->arch},{"processEvidenceId",target.processEvidenceId}};
        result["identity"]=targetJson; result["observerCycle"]=selected.cycle;
        result["leaseHandle"]=reinterpret_cast<std::uintptr_t>(originalHandle);
        if(observationOnly) {
            result["kind"]="REAL_OS_OBSERVER_ONLY_CONTROL";result["status"]="PASS";result["resources"]=resources(GetCurrentProcess());
            save(evidence/"result.json",result);std::cout<<Json{{"kind","observed"},{"pid",target.pid}}.dump()<<std::endl;return 0;
        }
        result["workerSha256"]=digest(argv[3]);
        result["resourceStages"]["afterDigest"]=resources(GetCurrentProcess());
        SessionRequest request; const auto guid=randomHex();
        request.sessionId="trace:"+guid.substr(0,8)+"-"+guid.substr(8,4)+"-"+guid.substr(12,4)+"-"+guid.substr(16,4)+"-"+guid.substr(20);
        request.nonce=randomHex();request.rootProcessId=target.processId;request.targets={target};
        result["resourceStages"]["afterNonce"]=resources(GetCurrentProcess());
        if(inputsOnly) {
            result["kind"]="REAL_OS_INPUTS_ONLY_CONTROL";result["status"]="PASS";
            save(evidence/"result.json",result);std::cout<<Json{{"kind","observed"},{"pid",target.pid}}.dump()<<std::endl;return 0;
        }
        Worker worker(argv[3],request.sessionId,request.nonce,evidence);
        worker.send("describe");auto frame=worker.receive(2000);
        check(frame.at("opcode")=="describe" && frame.at("body").at("policyId")=="analyzer-observe-only-1", "policy descriptor");
        const auto description=frame.at("body");
        if(probeMode)check(description.at("agentVariant")=="N5_TEST_ONLY_LIFECYCLE","isolated lifecycle worker required");
        if(!probeMode)check(description.at("agentVariant")!="N5_TEST_ONLY_LIFECYCLE","test-only worker prohibited for timezone acceptance");
        result["agentVariant"]=description.at("agentVariant");
        if(workerOnly) {
            worker.ack();worker.send("stop");frame=worker.receive(3000);
            check(frame.at("opcode")=="sessionStopped" && frame.at("body").at("cleanupStatus")=="complete","no-target worker cleanup");
            worker.ack();
            check(WaitForSingleObject(worker.process.h,3000)==WAIT_OBJECT_0,"no-target worker exit");
            DWORD code=1;check(GetExitCodeProcess(worker.process.h,&code) && code==0,"no-target worker exit status");
            result["resourceStages"]["afterWorkerStopBeforeDestruction"]=resources(GetCurrentProcess());
            result["kind"]="REAL_OS_NO_TARGET_WORKER_CONTROL";result["status"]="PASS";
            save(evidence/"result.json",result);std::cout<<Json{{"kind","observed"},{"pid",target.pid}}.dump()<<std::endl;return 0;
        }
        BackendDescriptor descriptor{"frida",description.at("version").get<std::string>(),result.at("workerSha256").get<std::string>(),
            "analyzer-observe-only-1","x64",{Architecture::x64},{Architecture::x64,Architecture::x86},
            {"api_entry","caller_module","existing_targets"},description.at("agentSourceHash").get<std::string>()};
        SessionModel model(request,request.targets,descriptor);
        worker.ack();worker.send("start",{{"phase","prepare"},{"profile","tz-core-1"},{"target",targetJson}});
        bool stopped=false, requestedStop=false;
        std::size_t selectedEvents=0;InitialCoverageBarrier initialBarrier;bool started=false;
        const auto requestStop=[&](StopReason reason){if(!requestedStop){requestedStop=true;
            worker.deadlines.stopRequested(Clock::now());model.requestStop(reason);worker.send("stop");}};
        worker.idle=[&]{if(timezoneMode && worker.deadlines.durationDue(Clock::now(),duration*1000))requestStop(StopReason::duration_elapsed);};
        Json events=Json::array();
        while (!stopped) {
            frame=worker.receive(requestedStop?3000:10000);
            const auto opcode=frame.at("opcode").get<std::string>();const auto& body=frame.at("body");
            const auto received=now();
            if (opcode=="attachAttemptStarted") {
                check(body.at("processId")==target.processId,"attempt process");verifyIdentityLease(*retained);
                accepted(model.accept(AttachAttemptStarted{target.processId},received));
                result["sameLeaseBeforeAttach"]=retained->handle.h==originalHandle;
                result["realAttach"]="ATTEMPTED"; save(evidence/"result.json",result);
                worker.ack();
            } else if (opcode=="ready") {
                check(body.at("processId")==target.processId && body.at("identityVerified")==true,"ready identity");
                verifyIdentityLease(*retained);
                result["bootstrapFacts"]=body.at("bootstrapFacts");
                std::vector<BindingRegistration> initial;std::set<std::string> resolved;Json acknowledgments=Json::array();result["registrations"]=Json::array();
                for(const auto& item:body.at("bindings")) {
                    const auto b=registration(item.at("binding"),request.sessionId);initial.push_back(b);
                    acknowledgments.push_back({{"token",item.at("token")},{"bindingId",b.bindingId}});
                    auto recorded=item.at("binding");recorded["bindingId"]=b.bindingId;recorded["phase"]="initial";result["registrations"].push_back(recorded);
                    if(b.resolution!=Resolution::unresolved)resolved.insert(b.bindingId);
                    if(b.api=="GetLocalTime"){result["binding"]=recorded;}
                }
                accepted(model.accept(Ready{target.processId,true,initial},received));
                initialBarrier.initialAccepted(target.processId,resolved);
                worker.ack({{"bindings",acknowledgments}});
                accepted(model.startRecording({target.processId}));worker.send("start",{{"phase","record"}});
            } else if(opcode=="bindingRegistered") {
                check(body.at("processId")==target.processId,"dynamic process");
                const auto b=registration(body.at("binding"),request.sessionId);
                accepted(model.accept(BindingRegistered{target.processId,b},received));
                auto recorded=body.at("binding");recorded["bindingId"]=b.bindingId;recorded["phase"]="dynamic";result["registrations"].push_back(recorded);
                if(delayProbeAck && b.api=="AnalyzerN5LifecycleProbe") {
                    std::cout<<Json{{"kind","binding_pending"},{"generation",b.generation}}.dump()<<std::endl;
                    Sleep(200); // Bounded owned-host control seam; callback/target never waits for ACK.
                }
                worker.ack({{"token",body.at("token")},{"bindingId",b.bindingId}});
            } else if (opcode=="coverage") {
                const auto coverage=normalizedCoverage(body);
                accepted(model.accept(coverage,received));worker.ack();
                if (!coverage.window.activeUntil) {
                    const auto& registered=model.bindings().at(coverage.bindingId).registration;
                    initialBarrier.windowAccepted(target.processId,coverage.bindingId,true);
                    if(!started && initialBarrier.complete({target.processId})){started=true;worker.deadlines.barrierEstablished(Clock::now());std::cout<<Json{{"kind","recording"},{"pid",target.pid},{"workerPid",GetProcessId(worker.process.h)}}.dump()<<std::endl;}
                    if(timezoneMode)std::cout<<Json{{"kind","binding_active"},{"bindingId",coverage.bindingId},{"apiCandidates",registered.apiCandidates},{"generation",registered.generation}}.dump()<<std::endl;
                }
                else {
                    result["closedCoverages"].push_back(body);
                    if(timezoneMode)std::cout<<Json{{"kind","binding_closed"},{"bindingId",coverage.bindingId},{"generation",coverage.generation}}.dump()<<std::endl;
                    if(model.bindings().at(coverage.bindingId).registration.api=="GetLocalTime")result["closedCoverage"]=body;
                }
            } else if (opcode=="eventBatch") {
                EventBatch batch{body.at("processId").get<std::string>(),frame.at("batchSequence").get<std::uint64_t>(),{}};
                for (const auto& raw:body.at("events")) {
                    const auto& binding=model.bindings().at(raw.at("bindingId").get<std::string>()).registration;
                    const auto e=normalizeEntry(raw,request,target,binding,descriptor);
                    batch.events.push_back(e);
                }
                accepted(model.accept(batch,received));Json admitted=Json::array();
                for(const auto& e:batch.events)admitted.push_back({{"bindingId",e.bindingId},{"sequence",e.sequence}});
                worker.ack({{"accepted",admitted}});
                events=Json::array();
                for (const auto& event:model.events()) {
                    const auto& e=event.entry;
                    events.push_back({{"eventId",e.eventId},{"sessionId",e.sessionId},{"sequence",e.sequence},{"receivedAt",event.receivedAt},{"observedAt",e.observedAt},
                        {"pid",e.pid},{"tid",e.tid},{"processId",e.processId},{"processEvidenceId",e.processEvidenceId},{"creationTimeTicks",e.creationTimeTicks},
                        {"processPath",e.processPath},{"architecture",retained->arch},{"bindingId",e.bindingId},{"api",e.api?Json(*e.api):Json(nullptr)},{"apiCandidates",e.apiCandidates},{"timezoneContext",contextName(e.timezoneContext)},{"callerModule",e.callerModule.value_or("")},
                        {"callerModulePath",e.callerModulePath.value_or("")},{"callerAddress",e.callerAddress.value_or("")},{"callerRva",e.callerRva.value_or("")},
                        {"backendDescriptorId",e.provenance.backendDescriptorId},{"agentBuildHash",e.provenance.agentBuildHash}});
                    auto& saved=events.back();
                    saved["callerGeneration"]=e.callerGeneration?Json(*e.callerGeneration):Json(nullptr);
                    saved["callerStatus"]=e.callerStatus==CallerStatus::matched?"matched":e.callerStatus==CallerStatus::unknown?"unknown":"failed";
                    saved["callerReason"]=e.callerReason?Json(*e.callerReason):Json(nullptr);
                    if(!e.callerModule)saved["callerModule"]=nullptr;
                    if(!e.callerModulePath)saved["callerModulePath"]=nullptr;
                    if(!e.callerRva)saved["callerRva"]=nullptr;
                }
                selectedEvents=0;
                for(const auto& e:model.events())if(!timezoneMode ||
                    (e.entry.callerModule==(probeMode?"trace_lifecycle_fixture.exe":"trace_timezone_fixture.exe") && std::find(e.entry.apiCandidates.begin(),e.entry.apiCandidates.end(),timezoneApi)!=e.entry.apiCandidates.end()))++selectedEvents;
                if (expectedEvents && selectedEvents>=expectedEvents)requestStop(StopReason::duration_elapsed);
            } else if (opcode=="loss") {
                const auto pid=body.at("processId").get<std::string>();std::vector<FailureCode> reasons;
                if(body.contains("reasonCodes"))for(const auto& code:body.at("reasonCodes"))reasons.push_back(failure({{"code",code},{"stage","collect"},{"processId",pid},{"message","actual loss reason"}}).code);
                accepted(model.accept(Loss{pid,body.at("droppedKnown").is_null()?std::optional<std::uint64_t>{}:std::optional(body.at("droppedKnown").get<std::uint64_t>()),body.at("lossUnknown").get<bool>(),body.at("internalSuppressed").get<std::uint64_t>(),reasons},received));
                result["loss"]=body;worker.ack();
            } else if (opcode=="error") {
                const auto error=failure(body);accepted(model.accept(error,received));result["backendError"]=body;worker.ack();
                if(error.bindingId)initialBarrier.bindingFailed(target.processId,*error.bindingId);
                else requestStop(StopReason::backend_error);
            } else if (opcode=="sessionStopped") {
                const auto cleanup=body.at("cleanupStatus")=="complete"?CleanupStatus::complete:CleanupStatus::unconfirmed;
                accepted(model.accept(SessionStopped{cleanup,body.at("reasonCode").get<std::string>()},received));
                worker.ack();result["cleanup"]=body;stopped=true;
            } else throw std::runtime_error("unknown normalized notice");
        }
        const auto exitRemaining=std::chrono::duration_cast<std::chrono::milliseconds>(worker.deadlines.capReceive(Clock::now()+std::chrono::milliseconds(3000))-Clock::now()).count();
        check(WaitForSingleObject(worker.process.h,static_cast<DWORD>((std::max)(0LL,exitRemaining)))==WAIT_OBJECT_0,"worker exit timeout");
        DWORD exitCode=0;check(GetExitCodeProcess(worker.process.h,&exitCode),"worker exit query");result["workerExitCode"]=exitCode;
        verifyIdentityLease(*retained);result["sameLeaseAfterDetach"]=retained->handle.h==originalHandle;
        result["targetAliveAfterDetach"]=WaitForSingleObject(retained->handle.h,0)==WAIT_TIMEOUT;
        result["events"]=events;result["modelEventCount"]=model.events().size();
        result["aggregates"]=Json::array();
        for(const auto& a:aggregateTrace(model)) result["aggregates"].push_back({
            {"aggregateId",a.aggregateId},{"sessionId",a.sessionId},{"processId",a.processId},{"tid",a.tid},
            {"bindingId",a.bindingId},{"api",a.api?Json(*a.api):Json(nullptr)},{"apiCandidates",a.apiCandidates},
            {"callerAddress",a.callerAddress?Json(*a.callerAddress):Json(nullptr)},
            {"callerModulePath",a.callerModulePath?Json(*a.callerModulePath):Json(nullptr)},
            {"callerGeneration",a.callerGeneration?Json(*a.callerGeneration):Json(nullptr)},
            {"callerStatus",a.callerStatus==CallerStatus::matched?"matched":a.callerStatus==CallerStatus::unknown?"unknown":"failed"},
            {"timezoneContext",contextName(a.timezoneContext)},{"eventIds",a.eventIds},{"count",a.count},{"countMeaning",a.countMeaning},
            {"firstObservedAt",a.firstObservedAt},{"lastObservedAt",a.lastObservedAt},{"evidenceId",a.evidenceId},
            {"coverageStatus",a.coverageStatus==AggregateCoverage::complete?"complete":a.coverageStatus==AggregateCoverage::partial?"partial":"unknown"}});
        result["resourceSamples"]={{"hostPrivatePeakEstimate",worker.peakHostPrivateBytes},{"workerPrivatePeakEstimate",worker.peakWorkerPrivateBytes},
            {"samples",worker.memorySamples},{"unavailableSamples",worker.unavailableMemorySamples},{"nominalIntervalMs",5},{"limitations","Sampled while waiting on worker pipe; not an exact continuous peak"}};
        check(!result.contains("backendError"),"backend reported failure");
        result["bindings"]=Json::array();
        for(const auto& [id,state]:model.bindings()) {
            auto stored=*std::find_if(result["registrations"].begin(),result["registrations"].end(),[&](const Json& b){return b.at("bindingId")==id;});
            stored["terminal"]=state.terminal;stored["status"]=state.status==BindingStatus::unavailable?"unavailable":state.status==BindingStatus::partial?"partial":"active_window";
            stored["reason"]=state.registration.resolution==Resolution::unresolved?(state.registration.exportModulePath?"export_resolution_failed":"module_not_loaded"):state.status==BindingStatus::partial?"coverage_gap":"";
            stored["windows"]=Json::array();for(const auto& w:state.windows)stored["windows"].push_back({{"activeFrom",w.activeFrom},{"activeUntil",w.activeUntil?Json(*w.activeUntil):Json(nullptr)},
                {"sequenceFirst",w.sequenceFirst?Json(*w.sequenceFirst):Json(nullptr)},{"sequenceLast",w.sequenceLast?Json(*w.sequenceLast):Json(nullptr)},{"complete",w.complete}});
            result["bindings"].push_back(stored);
        }
        result["sessionStatus"]=model.status()==SessionStatus::complete?"complete":model.status()==SessionStatus::partial?"partial":"failed";
        result["selectedEventCount"]=selectedEvents;
        check(exitCode==0 && (model.status()==SessionStatus::complete || (allowPartial && model.status()==SessionStatus::partial)) && selectedEvents==expectedEvents,"incomplete normalized session");
        check(result.at("targetAliveAfterDetach")==true,"target survival failed");
        result["status"]="PASS";save(evidence/"result.json",result);
        std::cout<<Json{{"kind","detached"},{"status","PASS"}}.dump()<<std::endl;return 0;
    } catch (const std::exception& error) {
        result["error"]=error.what();save(evidence/"result.json",result);
        std::cerr<<error.what()<<std::endl;return 1;
    }
}

int wmain(int argc,wchar_t** argv) {
    if(argc<5)return 2;
    const std::filesystem::path evidence(argv[4]);
    const auto mode=argc==6?std::wstring(argv[5]):L"";
    const bool warmupMode=mode==L"--cycle21" || mode==L"--observe21";
    if(!warmupMode && mode!=L"--cycle20" && mode!=L"--observe20" && mode!=L"--inputs20" && mode!=L"--worker20")return sessionRun(argc,argv,evidence);
    std::filesystem::create_directories(evidence);
    Json record{{"status","FAIL"},{"mode",utf8(mode)},{"before",resources(GetCurrentProcess())},{"cycles",Json::array()}};
    for(unsigned cycle=1;cycle<=(warmupMode?21u:20u);++cycle) {
        const auto directory=warmupMode?(cycle==1?"warmup":"measured-"+std::to_string(cycle-1)):"cycle-"+std::to_string(cycle);
        const auto status=sessionRun(5,argv,evidence/directory,mode==L"--observe20" || mode==L"--observe21",mode==L"--inputs20",mode==L"--worker20");
        Json row{{"cycle",cycle},{"exitCode",status},{"after",resources(GetCurrentProcess())}};
        if(warmupMode) {row["phase"]=cycle==1?"warmup":"measured";row["measuredIndex"]=cycle==1?Json(nullptr):Json(cycle-1);row["directory"]=directory;}
        record["cycles"].push_back(row);
        save(evidence/"cycles.json",record);
        if(status)return status;
        Sleep(50);
    }
    record["status"]="PASS";save(evidence/"cycles.json",record);
    std::cout<<Json{{"kind","cyclesComplete"},{"status","PASS"}}.dump()<<std::endl;return 0;
}
