// Internal N3B controlled-fixture driver, not a public CLI or arbitrary backend.
// Links the unchanged N2 Observer and SessionModel. No Frida headers here.
#include "runtime.h"
#include "trace_model.h"
#include "trace_aggregate.h"
#include <bcrypt.h>
#include <psapi.h>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <thread>
using namespace analyzer;
using namespace analyzer::trace;
namespace {
using Clock = std::chrono::steady_clock;
void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
std::string digest(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    check(bool(in), "cannot hash binary");
    return sha256(std::string(std::istreambuf_iterator<char>(in), {}));
}
std::string randomHex() {
    std::array<unsigned char,16> bytes{};
    check(BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0, "nonce RNG");
    const char* hex = "0123456789abcdef";
    std::string result;
    for (auto b : bytes) { result += hex[b >> 4]; result += hex[b & 15]; }
    return result;
}
void save(const std::filesystem::path& path, const Json& value) {
    std::ofstream out(path, std::ios::binary);
    out << value.dump(2) << '\n'; check(bool(out), "evidence write failed");
}
Json resources(HANDLE process) {
    PROCESS_MEMORY_COUNTERS_EX counters{};counters.cb=sizeof(counters);
    DWORD handles=0;
    check(GetProcessMemoryInfo(process,reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),sizeof(counters)),"Private Bytes query");
    check(GetProcessHandleCount(process,&handles),"handle count query");
    return {{"privateBytes",counters.PrivateUsage},{"handles",handles}};
}
std::optional<std::string> opt(const Json& value) {
    return value.is_null() ? std::nullopt : std::optional(value.get<std::string>());
}
class Worker {
public:
    Handle job, process, input, output;
    std::string session, nonce;
    std::uint64_t incoming = 0, outgoing = 0;
    std::ofstream log;
    Clock::time_point leaseSent = Clock::now();
    std::uint64_t peakHostPrivateBytes=0,peakWorkerPrivateBytes=0,memorySamples=0,unavailableMemorySamples=0;
    Worker(const std::wstring& binary, std::string s, std::string n, const std::filesystem::path& evidence)
        : session(std::move(s)), nonce(std::move(n)), log(evidence / "wire.jsonl", std::ios::binary) {
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        HANDLE childInRaw, parentOutRaw, parentInRaw, childOutRaw;
        check(CreatePipe(&childInRaw, &parentOutRaw, &security, 0), "input pipe");
        Handle childIn(childInRaw); output = Handle(parentOutRaw);
        check(CreatePipe(&parentInRaw, &childOutRaw, &security, 0), "output pipe");
        input = Handle(parentInRaw); Handle childOut(childOutRaw);
        check(SetHandleInformation(input.h, HANDLE_FLAG_INHERIT, 0) && SetHandleInformation(output.h, HANDLE_FLAG_INHERIT, 0), "pipe inheritance");
        job = Handle(CreateJobObjectW(nullptr, nullptr)); check(job.h != nullptr, "worker Job");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits)), "worker Job policy");
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        std::vector<unsigned char> storage(size);
        auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        check(InitializeProcThreadAttributeList(attributes, 1, 0, &size), "worker attributes");
        HANDLE inherited[]{childIn.h, childOut.h};
        const bool updated = UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr);
        if (!updated) { DeleteProcThreadAttributeList(attributes); throw std::runtime_error("worker handle whitelist"); }
        STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup); startup.lpAttributeList = attributes;
        auto command = L"\"" + binary + L"\" " + std::to_wstring(reinterpret_cast<std::uintptr_t>(childIn.h)) + L" " +
            std::to_wstring(reinterpret_cast<std::uintptr_t>(childOut.h)) + L" " + wide(session) + L" " + wide(nonce);
        PROCESS_INFORMATION info{};
        // Only our worker starts suspended so its own Job is assigned atomically.
        // The existing controlled target is never suspended or put in this Job.
        const bool created = CreateProcessW(binary.c_str(), command.data(), nullptr, nullptr, TRUE,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup.StartupInfo, &info);
        DeleteProcThreadAttributeList(attributes);
        check(created, "worker creation");
        process = Handle(info.hProcess); Handle thread(info.hThread);
        if (!AssignProcessToJobObject(job.h, process.h)) {
            TerminateProcess(process.h, 5); // Exact newly-created worker handle, never a target handle/PID.
            throw std::runtime_error("worker Job assignment");
        }
        BOOL belongs = FALSE;
        check(IsProcessInJob(process.h, job.h, &belongs) && belongs, "worker Job ownership");
        check(ResumeThread(thread.h) != MAXDWORD, "worker resume");
    }
    void send(const char* opcode, Json body = Json::object()) {
        Json frame{{"protocolVersion",1}, {"sessionId",session}, {"nonce",nonce}, {"batchSequence",++outgoing}, {"opcode",opcode}, {"body",body}};
        log << Json{{"direction","host-worker"},{"at",now()},{"frame",frame}}.dump() << '\n'; log.flush();
        const auto text = frame.dump(); const auto size = static_cast<std::uint32_t>(text.size());
        check(size && size <= 1024 * 1024, "host frame size");
        write(&size,4); write(text.data(),size); leaseSent = Clock::now();
    }
    Json receive(unsigned timeout) {
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeout);
        std::uint32_t size = 0; read(&size,4,deadline);
        check(size && size <= 1024 * 1024, "worker frame size");
        std::string text(size,'\0'); read(text.data(),size,deadline);
        std::vector<std::set<std::string>> keys;
        auto frame = Json::parse(text, [&](int, Json::parse_event_t event, Json& value) {
            if (event == Json::parse_event_t::object_start) keys.emplace_back();
            if (event == Json::parse_event_t::key) check(keys.back().insert(value.get<std::string>()).second, "duplicate wire key");
            if (event == Json::parse_event_t::object_end) keys.pop_back();
            return true;
        });
        log << Json{{"direction","worker-host"},{"at",now()},{"frame",frame}}.dump() << '\n'; log.flush();
        check(frame.is_object() && frame.size()==6 && frame.at("protocolVersion")==1 && frame.at("sessionId")==session && frame.at("nonce")==nonce &&
            frame.at("batchSequence").is_number_unsigned() && frame.at("batchSequence").get<std::uint64_t>()==incoming+1 && frame.at("body").is_object(), "PROTOCOL_ERROR");
        ++incoming; return frame;
    }
    void ack(Json extras = Json::object()) { extras["sequence"] = incoming; send("ack",extras); }
private:
    void write(const void* buffer, DWORD size) {
        auto* p = static_cast<const char*>(buffer);
        while (size) { DWORD done=0; check(WriteFile(output.h,p,size,&done,nullptr) && done, "IPC write"); p+=done;size-=done; }
    }
    void read(void* buffer, DWORD size, Clock::time_point deadline) {
        auto* p = static_cast<char*>(buffer);
        while (size) {
            if (WaitForSingleObject(process.h,0)==WAIT_TIMEOUT) {
                try {
                    const auto hostBytes=resources(GetCurrentProcess()).at("privateBytes").get<std::uint64_t>();
                    const auto workerBytes=resources(process.h).at("privateBytes").get<std::uint64_t>();
                    peakHostPrivateBytes=(std::max)(peakHostPrivateBytes,hostBytes);
                    peakWorkerPrivateBytes=(std::max)(peakWorkerPrivateBytes,workerBytes);++memorySamples;
                } catch(...) { ++unavailableMemorySamples; } // Process may exit between wait and sampling; never affect its cleanup.
            }
            check(Clock::now()<deadline, "worker response timeout");
            DWORD available=0; check(PeekNamedPipe(input.h,nullptr,0,nullptr,&available,nullptr), "IPC read closed");
            if (!available) {
                if (Clock::now()-leaseSent>=std::chrono::milliseconds(500)) send("start",{{"phase","lease"}});
                Sleep(5); continue;
            }
            DWORD done=0; check(ReadFile(input.h,p,(std::min)(size,available),&done,nullptr) && done, "IPC read"); p+=done;size-=done;
        }
    }
};
void accepted(std::optional<TraceFailure> error) { if (error) throw std::runtime_error(codeName(error->code)+": "+error->message); }
TraceFailure failure(const Json& body) {
    TraceFailure error; bool known=false;
    for (const auto code : {FailureCode::not_observed,FailureCode::identity_unverified,FailureCode::target_identity_mismatch,
        FailureCode::architecture_unsupported,FailureCode::attach_denied,FailureCode::backend_unavailable,FailureCode::backend_policy_rejected,
        FailureCode::process_exited,FailureCode::api_unavailable,FailureCode::hook_install_failed,FailureCode::script_error,
        FailureCode::protocol_error,FailureCode::ipc_error,FailureCode::trace_timeout,FailureCode::trace_budget_exceeded,FailureCode::cleanup_unconfirmed}) {
        if (body.at("code")==codeName(code)) {error.code=code;known=true;break;}
    }
    check(known,"unknown backend error code");
    const auto stage=body.at("stage").get<std::string>();
    if(stage=="prepare")error.stage=Stage::prepare;else if(stage=="attach")error.stage=Stage::attach;
    else if(stage=="identity")error.stage=Stage::identity;else if(stage=="hook")error.stage=Stage::hook;
    else if(stage=="collect")error.stage=Stage::collect;else if(stage=="stop")error.stage=Stage::stop;
    else throw std::runtime_error("unknown backend error stage");
    error.processId=body.at("processId").get<std::string>();error.message=body.at("message").get<std::string>();return error;
}
}
int sessionRun(int argc, wchar_t** argv,const std::filesystem::path& evidence,bool observationOnly=false,bool inputsOnly=false,bool workerOnly=false) {
    // PID, exact fixture path, worker, evidence; only tests invoke this binary.
    std::size_t expectedEvents=1;
    if(argc==6) {
        const std::wstring mode=argv[5];
        if(mode==L"--fixed-timing-17")expectedEvents=17;
        else if(mode==L"--caller-three")expectedEvents=3;
        else if(mode==L"--caller-threads")expectedEvents=40;
        else if(mode==L"--caller-reload")expectedEvents=2;
        else return 2;
    } else if(argc!=5)return 2;
    std::filesystem::create_directories(evidence);
    Json result{{"kind","REAL_OS_CONTROLLED_FIXTURE"},{"status","FAIL"},{"realAttach","NOT_RUN"}};
    try {
        result["resourceStages"]["entry"]=resources(GetCurrentProcess());
        check(std::filesystem::path(argv[2]).filename()==L"trace_fixture.exe", "owned fixture required");
        ObserveOptions options; options.pid=static_cast<DWORD>(std::stoul(argv[1])); options.cycles=1; options.intervalMs=0;
        IdentityLeases leases;
        const auto observed=observeWithLeases(options,leases); save(evidence/"observer.json",observed.report);
        const auto selected=std::find_if(leases.begin(),leases.end(),[&](const auto& l){return l.identity->pid==options.pid;});
        check(selected!=leases.end(), "IDENTITY_UNVERIFIED");
        const auto retained=selected->identity; const auto originalHandle=retained->handle.h;
        check(CompareStringOrdinal(retained->path.c_str(),-1,argv[2],-1,TRUE)==CSTR_EQUAL, "TARGET_IDENTITY_MISMATCH fixture path");
        check(retained->arch=="x64" || retained->arch=="x86", "ARCHITECTURE_UNSUPPORTED");
        verifyIdentityLease(*retained);
        result["resourceStages"]["afterObserver"]=resources(GetCurrentProcess());
        TargetIdentity target{retained->id,retained->pid,std::to_string(retained->created),utf8(retained->path),
            retained->arch=="x64"?Architecture::x64:Architecture::x86,selected->processEvidenceId};
        Json targetJson{{"processId",target.processId},{"pid",target.pid},{"creationTimeTicks",target.creationTimeTicks},{"path",target.path},
            {"runtimeArchitecture",retained->arch},{"processEvidenceId",target.processEvidenceId}};
        result["identity"]=targetJson; result["observerCycle"]=selected->cycle;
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
        if(workerOnly) {
            worker.ack();worker.send("stop");frame=worker.receive(3000);
            check(frame.at("opcode")=="sessionStopped" && frame.at("body").at("cleanupStatus")=="complete","no-target worker cleanup");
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
        BindingRegistration binding;
        bool stopped=false, requestedStop=false;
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
                const auto& b=body.at("binding");binding.processId=b.at("processId");binding.processEvidenceId=b.at("processEvidenceId");
                binding.api=b.at("api").get<std::string>();binding.apiCandidates=b.at("apiCandidates").get<std::vector<std::string>>();
                binding.apiModule=opt(b.at("apiModule"));binding.exportModule=opt(b.at("exportModule"));binding.exportModulePath=opt(b.at("exportModulePath"));
                binding.implementationModule=opt(b.at("implementationModule"));binding.implementationModulePath=opt(b.at("implementationModulePath"));
                binding.address=opt(b.at("address"));binding.generation=b.at("generation");
                check(b.at("resolution")=="export_address" || b.at("resolution")=="resolved_address_chain_unknown","binding resolution");
                binding.resolution=b.at("resolution")=="export_address"?Resolution::export_address:Resolution::resolved_address_chain_unknown;
                check(b.at("forwarderChain").empty(),"unexpected forwarder chain");
                binding.bindingId=bindingId(request.sessionId,binding);
                accepted(model.accept(Ready{target.processId,true,{binding}},received));
                result["binding"]=b;result["binding"]["bindingId"]=binding.bindingId;
                worker.ack({{"bindingId",binding.bindingId}});
                accepted(model.startRecording({target.processId}));worker.send("start",{{"phase","record"}});
            } else if (opcode=="coverage") {
                Coverage coverage;coverage.processId=body.at("processId");coverage.bindingId=body.at("bindingId");coverage.generation=body.at("generation");
                coverage.window=CoverageWindow{body.at("activeFrom").get<std::string>(),opt(body.at("activeUntil")),opt(body.at("sequenceFirst")),opt(body.at("sequenceLast")),body.at("complete").get<bool>()};
                coverage.status=BindingStatus::active_window;
                accepted(model.accept(coverage,received));worker.ack();
                if (!coverage.window->activeUntil) std::cout<<Json{{"kind","recording"},{"pid",target.pid},{"workerPid",GetProcessId(worker.process.h)}}.dump()<<std::endl;
                else result["closedCoverage"]=body;
            } else if (opcode=="eventBatch") {
                EventBatch batch{body.at("processId").get<std::string>(),frame.at("batchSequence").get<std::uint64_t>(),{}};
                for (const auto& raw:body.at("events")) {
                    EventEntry e;e.sessionId=request.sessionId;e.sequence=raw.at("sequence");e.eventId="te:"+request.sessionId.substr(6)+":"+target.processId+":"+e.sequence;
                    e.observedAt=raw.at("observedAt");e.pid=raw.at("pid");e.tid=raw.at("tid");e.processId=target.processId;e.creationTimeTicks=target.creationTimeTicks;
                    e.processPath=target.path;e.processEvidenceId=target.processEvidenceId;e.runtimeArchitecture=target.runtimeArchitecture;e.bindingId=raw.at("bindingId");
                    e.api=binding.api;e.apiCandidates=binding.apiCandidates;e.apiModule=binding.apiModule;e.implementationModule=binding.implementationModule;e.implementationModulePath=binding.implementationModulePath;
                    e.callerAddress=opt(raw.at("callerAddress"));e.callerModule=opt(raw.at("callerModule"));e.callerModulePath=opt(raw.at("callerModulePath"));e.callerRva=opt(raw.at("callerRva"));
                    if (!raw.at("callerGeneration").is_null())e.callerGeneration=raw.at("callerGeneration").get<std::uint64_t>();
                    check(raw.at("callerStatus")=="matched" || raw.at("callerStatus")=="unknown" || raw.at("callerStatus")=="failed","caller status");
                    e.callerStatus=raw.at("callerStatus")=="matched"?CallerStatus::matched:raw.at("callerStatus")=="unknown"?CallerStatus::unknown:CallerStatus::failed;e.callerReason=opt(raw.at("callerReason"));
                    e.timezoneContext=TimezoneContext::system_default_requested;e.provenance={descriptorId(descriptor),descriptor.agentBuildHash,specVersion,target.processEvidenceId,binding.bindingId};
                    batch.events.push_back(e);
                }
                accepted(model.accept(batch,received));worker.ack();
                events=Json::array();
                for (const auto& event:model.events()) {
                    const auto& e=event.entry;
                    events.push_back({{"eventId",e.eventId},{"sessionId",e.sessionId},{"sequence",e.sequence},{"receivedAt",event.receivedAt},{"observedAt",e.observedAt},
                        {"pid",e.pid},{"tid",e.tid},{"processId",e.processId},{"processEvidenceId",e.processEvidenceId},{"creationTimeTicks",e.creationTimeTicks},
                        {"processPath",e.processPath},{"architecture",retained->arch},{"bindingId",e.bindingId},{"api",*e.api},{"callerModule",e.callerModule.value_or("")},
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
                if (!requestedStop && model.events().size()>=expectedEvents) { requestedStop=true;model.requestStop(StopReason::duration_elapsed);worker.send("stop"); }
            } else if (opcode=="loss") {
                accepted(model.accept(Loss{body.at("processId").get<std::string>(),body.at("droppedKnown").get<std::uint64_t>(),body.at("lossUnknown").get<bool>(),body.at("internalSuppressed").get<std::uint64_t>(),{}},received));
                result["loss"]=body;worker.ack();
            } else if (opcode=="error") {
                accepted(model.accept(failure(body),received));result["backendError"]=body;worker.ack();
            } else if (opcode=="sessionStopped") {
                const auto cleanup=body.at("cleanupStatus")=="complete"?CleanupStatus::complete:CleanupStatus::unconfirmed;
                accepted(model.accept(SessionStopped{cleanup,body.at("reasonCode").get<std::string>()},received));
                result["cleanup"]=body;stopped=true;
            } else throw std::runtime_error("unknown normalized notice");
        }
        check(WaitForSingleObject(worker.process.h,3000)==WAIT_OBJECT_0,"worker exit timeout");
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
            {"timezoneContext","system_default_requested"},{"eventIds",a.eventIds},{"count",a.count},{"countMeaning",a.countMeaning},
            {"firstObservedAt",a.firstObservedAt},{"lastObservedAt",a.lastObservedAt},{"evidenceId",a.evidenceId},
            {"coverageStatus",a.coverageStatus==AggregateCoverage::complete?"complete":a.coverageStatus==AggregateCoverage::partial?"partial":"unknown"}});
        result["resourceSamples"]={{"hostPrivatePeakEstimate",worker.peakHostPrivateBytes},{"workerPrivatePeakEstimate",worker.peakWorkerPrivateBytes},
            {"samples",worker.memorySamples},{"unavailableSamples",worker.unavailableMemorySamples},{"nominalIntervalMs",5},{"limitations","Sampled while waiting on worker pipe; not an exact continuous peak"}};
        check(!result.contains("backendError"),"backend reported failure");
        check(exitCode==0 && model.status()==SessionStatus::complete && model.events().size()==expectedEvents && events.size()==expectedEvents,"incomplete normalized session");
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
