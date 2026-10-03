#include "trace_cli.h"
#include "trace_group_host.h"
#include "trace_failure_report.h"
#include <set>

namespace analyzer::trace {
namespace {
[[noreturn]] void argument(const char* message){throw Error(2,"ARGUMENT","cli",message);}
std::uint32_t number(const std::wstring& value){std::uint64_t n=0;if(value.empty())argument("Missing number");for(auto c:value){if(c<L'0' || c>L'9' || n>429496729)argument("Expected bounded decimal number");n=n*10+(c-L'0');}if(!n || n>UINT32_MAX)argument("Number must be positive uint32");return static_cast<std::uint32_t>(n);}
std::wstring fixedWorker(){std::wstring self(32768,L'\0');const auto n=GetModuleFileNameW(nullptr,self.data(),static_cast<DWORD>(self.size()));if(!n || n>=self.size())throw Error(5,"INTERNAL_ERROR","trace","Cannot locate fixed product assets",GetLastError());self.resize(n);return (fs::path(self).parent_path()/L"analyzer-trace-worker.exe").wstring();}
std::filesystem::path privateEvidence(){std::wstring tmp(32768,L'\0');const auto n=GetTempPathW(static_cast<DWORD>(tmp.size()),tmp.data());if(!n || n>=tmp.size())throw Error(5,"INTERNAL_ERROR","trace","Cannot locate private local evidence directory",GetLastError());tmp.resize(n);
    const auto directory=fs::path(localPath(tmp))/(L"Analyzer-trace-"+wide(workerclient::randomHex()));if(!fs::create_directory(directory))throw Error(5,"INTERNAL_ERROR","trace","Cannot create unique private evidence directory");return directory;}
TraceFailure preflight(const Result& prior){const auto& ds=prior.report.at("diagnostics");
    const auto last=ds.empty()?Json::object():ds.back();const auto code=last.value("code","IDENTITY_UNVERIFIED");
    const auto mapped=code=="NOT_OBSERVED"?FailureCode::not_observed:code=="ARCHITECTURE_UNSUPPORTED"?FailureCode::architecture_unsupported:code=="TARGET_IDENTITY_MISMATCH"?FailureCode::target_identity_mismatch:code=="PROCESS_EXITED"?FailureCode::process_exited:FailureCode::identity_unverified;
    const auto native=last.value("nativeError",Json(nullptr));return {mapped,Stage::identity,{},{},native.is_number_integer()?std::optional(native.get<std::uint32_t>()):std::nullopt,last.value("message","No current verified Observer identity/lease")};}
TraceFailure driver(const std::exception& e){const std::string code=workerclient::driverFailureCode(e.what());const auto mapped=code=="BACKEND_POLICY_REJECTED"?FailureCode::backend_policy_rejected:code=="TRACE_TIMEOUT"?FailureCode::trace_timeout:code=="CLEANUP_UNCONFIRMED"?FailureCode::cleanup_unconfirmed:code=="IPC_ERROR"?FailureCode::ipc_error:code=="PROTOCOL_ERROR"?FailureCode::protocol_error:FailureCode::backend_unavailable;return {mapped,Stage::transport,{},{},{},e.what()};}
}
TraceOptions parseTraceOptions(const std::vector<std::wstring>& args){TraceOptions out;out.observation.cycles=1;out.observation.intervalMs=0;std::set<std::wstring> seen;
    for(std::size_t i=0;i<args.size();++i){const auto& key=args[i];if(!seen.insert(key).second)argument("Duplicate option");
        if(key==L"--json"){out.json=true;continue;}if(key==L"--verbose"){out.verbose=true;continue;}
        if(key!=L"--pid" && key!=L"--exe" && key!=L"--baseline" && key!=L"--scope" && key!=L"--duration-ms" && key!=L"--max-events" && key!=L"--output")argument("Unknown or unsupported trace option");
        if(++i>=args.size() || args[i].empty() || args[i].starts_with(L"--"))argument("Missing option value");const auto& value=args[i];
        if(key==L"--pid")out.observation.pid=number(value);else if(key==L"--exe")out.observation.exe=value;else if(key==L"--baseline")out.observation.baseline=value;else if(key==L"--output")out.output=value;
        else if(key==L"--scope"){if(value==L"root")out.scope=Scope::root;else if(value==L"existing-tree")out.scope=Scope::existing_tree;else argument("Unsupported scope");}
        else if(key==L"--duration-ms"){out.limits.durationMs=number(value);if(out.limits.durationMs>30000)argument("Duration exceeds 30000ms");}
        else{out.limits.maxEvents=number(value);if(out.limits.maxEvents>20000)argument("Event limit exceeds 20000");}
    }
    if(!out.observation.pid && out.observation.exe.empty() && out.observation.baseline.empty())argument("Trace requires an existing target selector");
    if(!out.observation.exe.empty() && !out.observation.baseline.empty())argument("EXE and baseline are mutually exclusive");return out;
}
Result trace(const TraceOptions& options,std::function<bool()> cancelled,std::function<void(const std::string&)> ready){
    const auto begin=workerclient::Clock::now();IdentityLeases leases;auto prior=observeWithLeases(options.observation,leases);TraceReportContext context;context.scope=options.scope;context.limits=options.limits;
    if(prior.exitCode){context.failures.push_back(preflight(prior));return finalizeTraceReport(std::move(prior),context);}
    FrozenSelection frozen;
    try{frozen=freezeTraceSelection(prior,leases,options.scope);}
    catch(const Error& e){if(e.code=="PROCESS_EXITED"){applyTraceFailureStatus(prior,SessionStatus::failed);context.failures.push_back({FailureCode::process_exited,Stage::identity,{},{},e.native?std::optional<std::uint32_t>(e.native):std::nullopt,e.what()});}
        else context.failures.push_back(finishTracePreflightFailure(prior,e));return finalizeTraceReport(std::move(prior),context);}
    context.frozen=&frozen;for(const auto& cycle:prior.report.at("runtimeObservation").at("cycles"))if(cycle.at("index")==frozen.observerCycle)context.selectionIncomplete=cycle.at("status")!="complete";
    std::unique_ptr<TraceGroupHost> group;
    try{group=std::make_unique<TraceGroupHost>(frozen,options.scope,fixedWorker(),privateEvidence(),options.limits,std::move(cancelled),std::move(ready),&prior.report);
        group->prepare();group->record();group->run();group->result();}
    catch(const std::exception& e){context.failures.push_back(driver(e));if(group)group->failureResult(e.what());}
    if(group){context.model=&group->model();context.request=&group->request();context.backend=&group->descriptor();context.frozen=&group->frozen();context.cleanup=group->cleanupResult();
        context.startedAt=group->startedAt();context.completedAt=group->completedAt();context.recordingStartedAt=group->recordingStartedAt();context.recordingEndedAt=group->recordingEndedAt();}
    auto result=finalizeTraceReport(std::move(prior),context);result.report["analysis"]["durationMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(workerclient::Clock::now()-begin).count();
    if(group)group->reconcilePublicReport(result.report);return result;
}
}
