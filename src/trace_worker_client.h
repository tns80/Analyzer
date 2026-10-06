#pragma once
// Private fixed-worker transport and normalized codec, shared by all host paths.
// Platform handles/wire JSON stay here, outside the ITraceBackend value boundary.
#include "core.h"
#include "trace_model.h"
#include "trace_host_deadlines.h"
#include "trace_wire.h"
#include <bcrypt.h>
#include <psapi.h>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <thread>
namespace analyzer::trace::workerclient {
using Clock = std::chrono::steady_clock;
inline void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
inline std::string digest(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    check(bool(in), "cannot hash binary");
    return sha256(std::string(std::istreambuf_iterator<char>(in), {}));
}
inline std::string randomHex() {
    std::array<unsigned char,16> bytes{};
    check(BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0, "nonce RNG");
    const char* hex = "0123456789abcdef";
    std::string result;
    for (auto b : bytes) { result += hex[b >> 4]; result += hex[b & 15]; }
    return result;
}
inline void save(const std::filesystem::path& path, const Json& value) {
    std::ofstream out(path, std::ios::binary);
    out << value.dump(2) << '\n'; check(bool(out), "evidence write failed");
}
inline Json resources(HANDLE process) {
    PROCESS_MEMORY_COUNTERS_EX counters{};counters.cb=sizeof(counters);
    DWORD handles=0;
    check(GetProcessMemoryInfo(process,reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters),sizeof(counters)),"Private Bytes query");
    check(GetProcessHandleCount(process,&handles),"handle count query");
    return {{"privateBytes",counters.PrivateUsage},{"handles",handles}};
}
inline std::optional<std::string> opt(const Json& value) {
    return value.is_null() ? std::nullopt : std::optional(value.get<std::string>());
}
inline BindingRegistration registration(const Json& b,const std::string& session) {
    check(b.at("generation").is_number_unsigned(),"PROTOCOL_ERROR: binding generation type");
    BindingRegistration result;result.processId=b.at("processId");result.processEvidenceId=b.at("processEvidenceId");
    result.api=opt(b.at("api"));result.apiCandidates=b.at("apiCandidates").get<std::vector<std::string>>();
    result.apiModule=opt(b.at("apiModule"));result.exportModule=opt(b.at("exportModule"));result.exportModulePath=opt(b.at("exportModulePath"));
    result.implementationModule=opt(b.at("implementationModule"));result.implementationModulePath=opt(b.at("implementationModulePath"));
    result.address=opt(b.at("address"));result.generation=b.at("generation");
    const std::string resolution=b.at("resolution");
    if(resolution=="export_address")result.resolution=Resolution::export_address;
    else if(resolution=="forwarder_resolved")result.resolution=Resolution::forwarder_resolved;
    else if(resolution=="resolved_address_chain_unknown")result.resolution=Resolution::resolved_address_chain_unknown;
    else if(resolution=="unresolved")result.resolution=Resolution::unresolved;
    else throw std::runtime_error("PROTOCOL_ERROR: binding resolution");
    for(const auto& f:b.at("forwarderChain"))result.forwarderChain.push_back({f.at("module"),f.at("symbol"),f.at("forwarderTarget")});
    result.bindingId=bindingId(session,result);return result;
}
inline const char* contextName(TimezoneContext c) {
    return c==TimezoneContext::system_default_requested?"system_default_requested":c==TimezoneContext::explicit_argument?"explicit_argument":c==TimezoneContext::not_applicable?"not_applicable":"unknown";
}
class Worker {
public:
    Handle job, process, input, output;
    std::string session, nonce;
    std::uint64_t incoming = 0, outgoing = 0;
    std::ofstream log;
    Clock::time_point leaseSent = Clock::now();
    std::uint64_t peakHostPrivateBytes=0,peakWorkerPrivateBytes=0,memorySamples=0,unavailableMemorySamples=0;
    std::function<void()> idle;
    TraceHostDeadlines deadlines;
    CleanupTiming cleanupTiming;
#ifdef ANALYZER_TESTING
    // Fixed observation only; no callbacks/IO/allocations in the cleanup tail.
    struct NormalOperations {std::uint64_t send=0,write=0,read=0,decode=0,log=0,sample=0,sleep=0,wait=0;bool operator==(const NormalOperations&)const=default;};
    NormalOperations normalOperations,operationsAtExpiry;
#endif
    bool cleanupOutcomeReturned()const noexcept{return cleanupTiming.phase==CleanupPhase::outcome_returned;}
    // The Job owns only the suspended-at-creation worker, never selected targets.
    // No JSON, logging, callback, receive retry or process wait in this boundary.
    CleanupStatus finishCleanup(bool confirmed) noexcept {
        if(cleanupOutcomeReturned())return cleanupTiming.confirmed?CleanupStatus::complete:CleanupStatus::unconfirmed;
        const auto current=Clock::now();
        if(deadlines.cleanupDue(current)){markExpiry(current);confirmed=false;}
        if(!confirmed) {
            cleanupTiming.phase=CleanupPhase::containment;
            cleanupTiming.containmentIssued=Clock::now();
            if(job.h!=INVALID_HANDLE_VALUE && job.h!=nullptr) {
                cleanupTiming.jobCloseSucceeded=CloseHandle(job.h)!=FALSE;
                if(cleanupTiming.jobCloseSucceeded)job.h=INVALID_HANDLE_VALUE;
                else cleanupTiming.jobCloseError=GetLastError();
            }
            cleanupTiming.containmentCompleted=Clock::now();
        }
        cleanupTiming.confirmed=confirmed;
        cleanupTiming.outcomeReady=Clock::now();
        cleanupTiming.phase=CleanupPhase::outcome_returned;
        return confirmed?CleanupStatus::complete:CleanupStatus::unconfirmed;
    }
    // First executable expiry observation goes directly to exact owned Job
    // containment. No normal transport, model, logging or worker-exit wait here.
    bool observeCleanupExpiry() noexcept {
        if(cleanupOutcomeReturned())return cleanupTiming.firstExpiryObserved.has_value();
        if(!deadlines.stop)return false;
        const auto current=Clock::now();
        if(!deadlines.cleanupDue(current))return false;
        markExpiry(current);finishCleanup(false);
        cleanupTiming.resultReturned=Clock::now(); // caller observes primitive return
        return true;
    }
    void checkCleanupProgress() {
        if(observeCleanupExpiry() || cleanupOutcomeReturned())
            throw std::runtime_error("CLEANUP_UNCONFIRMED: cooperative cleanup outcome already returned");
    }
    unsigned remainingCleanupWait(unsigned requested) {
        checkCleanupProgress();const auto current=normalNow();
        const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadlines.capReceive(responseDeadline(current,requested))-current).count();
        return static_cast<unsigned>((std::max)(0LL,remaining));
    }
    CleanupStatus finishStoppedWorker(bool stopped,bool confirmed) {
        if(cleanupOutcomeReturned())return cleanupTiming.confirmed?CleanupStatus::complete:CleanupStatus::unconfirmed;
        if(!stopped || !confirmed)return finishAndObserve(false);
        checkCleanupProgress();const auto wait=remainingCleanupWait(3000);
#ifdef ANALYZER_TESTING
        ++normalOperations.wait;
#endif
        const auto state=WaitForSingleObject(process.h,wait);
        if(observeCleanupExpiry())return CleanupStatus::unconfirmed;
        return finishAndObserve(state==WAIT_OBJECT_0);
    }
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
        checkCleanupProgress();
#ifdef ANALYZER_TESTING
        ++normalOperations.send;
#endif
        Json frame{{"protocolVersion",1}, {"sessionId",session}, {"nonce",nonce}, {"batchSequence",++outgoing}, {"opcode",opcode}, {"body",body}};
        checkCleanupProgress();
#ifdef ANALYZER_TESTING
        ++normalOperations.log;
#endif
        log << Json{{"direction","host-worker"},{"at",now()},{"frame",frame}}.dump() << '\n'; log.flush();
        checkCleanupProgress();
        const auto text = frame.dump(); const auto size = static_cast<std::uint32_t>(text.size());
        check(size && size <= 1024 * 1024, "host frame size");
        write(&size,4); write(text.data(),size); leaseSent = normalNow();
    }
    Json receive(unsigned timeout) {
        const auto deadline = responseDeadline(normalNow(),timeout);
        std::uint32_t size = 0; read(&size,4,deadline);
        check(size && size <= 1024 * 1024, "PROTOCOL_ERROR: worker frame length");
        std::string text(size,'\0'); read(text.data(),size,deadline);
        checkReceiveDeadline(deadline);
#ifdef ANALYZER_TESTING
        ++normalOperations.decode;
#endif
        auto frame = wire::decode(text);
        checkReceiveDeadline(deadline);
#ifdef ANALYZER_TESTING
        ++normalOperations.log;
#endif
        log << Json{{"direction","worker-host"},{"at",now()},{"frame",frame}}.dump() << '\n'; log.flush();
        checkReceiveDeadline(deadline);
        wire::envelope(frame,session,nonce,incoming);
        ++incoming; return frame;
    }
    void ack(Json extras = Json::object()) { checkCleanupProgress();extras["sequence"] = incoming; send("ack",extras); }
    Json exitObservation() const {
        DWORD code=STILL_ACTIVE;const bool queried=GetExitCodeProcess(process.h,&code)!=FALSE;
        return {{"workerPid",GetProcessId(process.h)},{"exitCode",queried?Json(code):Json(nullptr)},
            {"processSignaled",WaitForSingleObject(process.h,0)==WAIT_OBJECT_0},{"exitCodeQueryError",queried?Json(nullptr):Json(GetLastError())}};
    }
private:
    void markExpiry(Clock::time_point at) noexcept {
        if(cleanupTiming.firstExpiryObserved)return;
        cleanupTiming.firstExpiryObserved=at;cleanupTiming.phase=CleanupPhase::expiry_observed;
#ifdef ANALYZER_TESTING
        operationsAtExpiry=normalOperations;
#endif
    }
    CleanupStatus finishAndObserve(bool confirmed) noexcept {
        const auto result=finishCleanup(confirmed);cleanupTiming.resultReturned=Clock::now();return result;
    }
    Clock::time_point normalNow() {
        checkCleanupProgress();const auto current=Clock::now();
        if(deadlines.cleanupDue(current)) {
            markExpiry(current);finishAndObserve(false);
            throw std::runtime_error("CLEANUP_UNCONFIRMED: cooperative cleanup deadline observed");
        }
        return current;
    }
    void checkReceiveDeadline(Clock::time_point response) {
        const auto current=normalNow();
        check(current<deadlines.capReceive(response),"worker response timeout");
    }
    void write(const void* buffer, DWORD size) {
        auto* p = static_cast<const char*>(buffer);
        while (size) {
            checkCleanupProgress();
#ifdef ANALYZER_TESTING
            ++normalOperations.write;
#endif
            DWORD done=0;const auto ok=WriteFile(output.h,p,size,&done,nullptr);
            checkCleanupProgress();check(ok && done,"IPC write");p+=done;size-=done;
        }
    }
    void read(void* buffer, DWORD size, Clock::time_point deadline) {
        auto* p = static_cast<char*>(buffer);
        while (size) {
            checkReceiveDeadline(deadline);
            if (WaitForSingleObject(process.h,0)==WAIT_TIMEOUT) {
#ifdef ANALYZER_TESTING
                ++normalOperations.sample;
#endif
                try {
                    const auto hostBytes=resources(GetCurrentProcess()).at("privateBytes").get<std::uint64_t>();
                    const auto workerBytes=resources(process.h).at("privateBytes").get<std::uint64_t>();
                    peakHostPrivateBytes=(std::max)(peakHostPrivateBytes,hostBytes);
                    peakWorkerPrivateBytes=(std::max)(peakWorkerPrivateBytes,workerBytes);++memorySamples;
                } catch(...) { ++unavailableMemorySamples; } // Process may exit between wait and sampling; never affect its cleanup.
            }
            checkReceiveDeadline(deadline);
            DWORD available=0;
            if(!PeekNamedPipe(input.h,nullptr,0,nullptr,&available,nullptr)) {
                const auto pipeError=GetLastError();auto observed=exitObservation();observed["pipeError"]=pipeError;
                if(observed.at("exitCode")==5)
                    throw std::runtime_error("TRACE_BUDGET_EXCEEDED: held worker budget exit: "+observed.dump());
                if(observed.at("exitCode")==6)
                    throw std::runtime_error("PROTOCOL_ERROR: held worker protocol exit: "+observed.dump());
                throw std::runtime_error("IPC read closed: "+observed.dump());
            }
            if (!available) {
                if(idle)idle();
                checkReceiveDeadline(deadline);
                if (normalNow()-leaseSent>=std::chrono::milliseconds(500)) send("start",{{"phase","lease"}});
                const auto current=normalNow();
                const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadlines.capReceive(deadline)-current).count();
#ifdef ANALYZER_TESTING
                ++normalOperations.sleep;
#endif
                Sleep(static_cast<DWORD>((std::max)(0LL,(std::min)(static_cast<long long>(TraceHostDeadlines::cleanupPollQuantumMs),remaining))));continue;
            }
            checkReceiveDeadline(deadline);
#ifdef ANALYZER_TESTING
            ++normalOperations.read;
#endif
            DWORD done=0;const auto ok=ReadFile(input.h,p,(std::min)(size,available),&done,nullptr);
            checkReceiveDeadline(deadline);check(ok && done,"IPC read");p+=done;size-=done;
        }
        checkReceiveDeadline(deadline);
    }
};
inline void accepted(std::optional<TraceFailure> error) { if (error) throw std::runtime_error(codeName(error->code)+": "+error->message); }
inline TraceFailure failure(const Json& body) {
    TraceFailure error; bool known=false;
    for (const auto code : {FailureCode::not_observed,FailureCode::identity_unverified,FailureCode::target_identity_mismatch,
        FailureCode::architecture_unsupported,FailureCode::attach_denied,FailureCode::backend_unavailable,FailureCode::backend_policy_rejected,
        FailureCode::process_exited,FailureCode::child_disappeared,FailureCode::api_unavailable,FailureCode::hook_install_failed,FailureCode::script_error,
        FailureCode::protocol_error,FailureCode::ipc_error,FailureCode::trace_timeout,FailureCode::trace_budget_exceeded,FailureCode::trace_cancelled,FailureCode::cleanup_unconfirmed,FailureCode::process_budget}) {
        if (body.at("code")==codeName(code)) {error.code=code;known=true;break;}
    }
    check(known,"PROTOCOL_ERROR: unknown backend error code");
    const auto stage=body.at("stage").get<std::string>();
    if(stage=="prepare")error.stage=Stage::prepare;else if(stage=="attach")error.stage=Stage::attach;
    else if(stage=="identity")error.stage=Stage::identity;else if(stage=="hook")error.stage=Stage::hook;
    else if(stage=="collect")error.stage=Stage::collect;else if(stage=="stop")error.stage=Stage::stop;else if(stage=="transport")error.stage=Stage::transport;
    else throw std::runtime_error("PROTOCOL_ERROR: unknown backend error stage");
    error.processId=body.at("processId").get<std::string>();
    if(body.contains("bindingId"))error.bindingId=opt(body.at("bindingId"));
    error.message=body.at("message").get<std::string>();return error;
}
inline Coverage normalizedCoverage(const Json& body) {
    check(body.at("generation").is_number_unsigned(),"PROTOCOL_ERROR: coverage generation type");
    Coverage c;c.processId=body.at("processId");c.bindingId=body.at("bindingId");c.generation=body.at("generation");
    c.window={body.at("activeFrom").get<std::string>(),opt(body.at("activeUntil")),opt(body.at("sequenceFirst")),opt(body.at("sequenceLast")),body.at("complete").get<bool>()};
    check(body.at("status")=="active_window" || body.at("status")=="partial","PROTOCOL_ERROR: coverage status");
    c.status=body.at("status")=="partial"?BindingStatus::partial:BindingStatus::active_window;
    if(body.contains("reasonCodes"))for(const auto& code:body.at("reasonCodes"))
        c.reasonCodes.push_back(failure({{"code",code},{"stage","collect"},{"processId",c.processId},{"message","coverage reason"}}).code);
    return c;
}
inline EventEntry normalizeEntry(const Json& raw,const SessionRequest& request,const TargetIdentity& target,
                                const BindingRegistration& binding,const BackendDescriptor& descriptor) {
check(raw.at("pid").is_number_unsigned() && raw.at("pid").get<std::uint64_t>()==target.pid &&
    raw.at("tid").is_number_unsigned() && raw.at("tid").get<std::uint64_t>()>0 && raw.at("tid").get<std::uint64_t>()<=MAXDWORD,
    "PROTOCOL_ERROR: event process/thread identity type");
EventEntry e;e.sessionId=request.sessionId;e.sequence=raw.at("sequence");e.eventId="te:"+request.sessionId.substr(6)+":"+target.processId+":"+e.sequence;
e.observedAt=raw.at("observedAt");e.pid=raw.at("pid");e.tid=raw.at("tid");e.processId=target.processId;e.creationTimeTicks=target.creationTimeTicks;
e.processPath=target.path;e.processEvidenceId=target.processEvidenceId;e.runtimeArchitecture=target.runtimeArchitecture;e.bindingId=raw.at("bindingId");
e.api=binding.api;e.apiCandidates=binding.apiCandidates;e.apiModule=binding.apiModule;e.implementationModule=binding.implementationModule;e.implementationModulePath=binding.implementationModulePath;
e.callerAddress=opt(raw.at("callerAddress"));e.callerModule=opt(raw.at("callerModule"));e.callerModulePath=opt(raw.at("callerModulePath"));e.callerRva=opt(raw.at("callerRva"));
if (!raw.at("callerGeneration").is_null()){check(raw.at("callerGeneration").is_number_unsigned(),"PROTOCOL_ERROR: caller generation type");e.callerGeneration=raw.at("callerGeneration").get<std::uint64_t>();}
check(raw.at("callerStatus")=="matched" || raw.at("callerStatus")=="unknown" || raw.at("callerStatus")=="failed","PROTOCOL_ERROR: caller status");
e.callerStatus=raw.at("callerStatus")=="matched"?CallerStatus::matched:raw.at("callerStatus")=="unknown"?CallerStatus::unknown:CallerStatus::failed;e.callerReason=opt(raw.at("callerReason"));
const std::string context=raw.at("timezoneContext");
if(context=="system_default_requested")e.timezoneContext=TimezoneContext::system_default_requested;
else if(context=="explicit_argument")e.timezoneContext=TimezoneContext::explicit_argument;
else if(context=="unknown")e.timezoneContext=TimezoneContext::unknown;
else throw std::runtime_error("PROTOCOL_ERROR: timezone context");
e.provenance={descriptorId(descriptor),descriptor.agentBuildHash,specVersion,target.processEvidenceId,binding.bindingId};
return e;
}

}
