// Fixed no-attach capacity probe. All trace input below is TEST_SEAM, not
// a claim about real system exports, hooks, forwarders, callers or lifecycle.
#include "trace_report.h"
#include "trace_raw_bytes.h"
#include "fake_trace_backend.h"
#include <iostream>
#include <iomanip>
#include <sstream>
using namespace analyzer;
using namespace analyzer::trace;
namespace {
void accept(SessionModel& model,const BackendNotice& n) {
    if(const auto e=model.accept(n,"2026-10-03T04:00:00.600Z"))throw std::runtime_error(codeName(e->code)+": "+e->message);
}
std::string address(unsigned n){std::ostringstream s;s<<"0x"<<std::hex<<std::setfill('0')<<std::setw(16)<<n;return s.str();}
}
int main(){
    Json result={{"kind","N9_REPORT_ADMISSION_CAPACITY_PROBE"},{"evidenceLevel","TEST_SEAM_NO_TARGET_ATTACH"},{"targetAttach","NOT_RUN"},{"nativeBackendChange",false}};
    try {
        ObserveOptions observation;observation.pid=GetCurrentProcessId();observation.cycles=1;observation.intervalMs=0;
        IdentityLeases leases;auto prior=observeWithLeases(observation,leases);
        if(prior.exitCode)throw std::runtime_error("Self Observer prerequisite failed");
        const auto priorHash=sha256(prior.report.dump());auto frozen=freezeTraceSelection(prior,leases,Scope::root);
        auto descriptor=testing::FakeBackend{}.describe();descriptor.buildId=sha256("N9 no-attach capacity probe");
        const auto& t=frozen.candidates.front();SessionRequest request;
        request.sessionId="trace:12345678-1234-1234-1234-123456789abc";request.nonce=std::string(32,'a');request.rootProcessId=t.processId;request.targets=frozen.attemptQueue;
        SessionModel model(request,frozen.candidates,descriptor);
        accept(model,AttachAttemptStarted{t.processId});
        BindingRegistration b;b.processId=t.processId;b.processEvidenceId=t.processEvidenceId;b.api="GetLocalTime";b.apiCandidates={"GetLocalTime"};b.apiModule="kernel32.dll";
        b.exportModule="kernel32.dll";b.exportModulePath="C:\\Windows\\System32\\kernel32.dll";
        b.implementationModule="kernelbase.dll";b.implementationModulePath="C:\\Windows\\System32\\kernelbase.dll";
        b.address=address(0x10001000);b.resolution=Resolution::export_address;b.bindingId=bindingId(request.sessionId,b);
        accept(model,Ready{t.processId,true,{b}});
        if(auto e=model.startRecording({t.processId}))throw std::runtime_error(e->message);
        Coverage window{t.processId,b.bindingId,0,{"2026-10-03T04:00:00.100Z",{},{},{},false},BindingStatus::active_window,{}};
        accept(model,window);window.window.activeUntil="2026-10-03T04:00:00.200Z";window.window.complete=true;accept(model,window);
        // Opaque strings at the declared UTF8 byte boundary exercise projection
        // escaping. They deliberately do not purport to be Windows loader facts.
        for(unsigned generation=1;generation<64;++generation){
            b.generation=generation;b.forwarderChain.clear();b.resolution=Resolution::forwarder_resolved;
            for(unsigned hop=0;hop<8;++hop){
                std::string module(4096,'\\');module.back()=static_cast<char>('a'+hop);
                std::string symbol(4094,'"');symbol.back()=static_cast<char>('a'+hop);
                b.forwarderChain.push_back({module,symbol,module+"."+symbol});
            }
            b.exportModulePath="C:\\";for(unsigned i=0;i<4080;++i)*b.exportModulePath+="a\\";*b.exportModulePath+="kernel32.dll";
            b.bindingId=bindingId(request.sessionId,b);accept(model,BindingRegistered{t.processId,b});
            window={t.processId,b.bindingId,generation,{"2026-10-03T04:00:00.300Z",{},{},{},false},BindingStatus::active_window,{}};accept(model,window);
            if(generation<63){window.window.activeUntil="2026-10-03T04:00:00.400Z";window.window.complete=true;accept(model,window);}
        }
        std::string callerPath="C:\\";for(unsigned i=0;i<4080;++i)callerPath+="a\\";callerPath+="probe.dll";
        std::optional<TraceFailure> stopped;unsigned sent=0;
        for(unsigned i=1;i<=20000;++i){
            EventEntry e;e.eventId="te:"+request.sessionId.substr(6)+":"+t.processId+":"+std::to_string(i);e.sessionId=request.sessionId;e.sequence=std::to_string(i);e.observedAt="2026-10-03T04:00:00.500Z";
            e.pid=t.pid;e.tid=i;e.processId=t.processId;e.creationTimeTicks=t.creationTimeTicks;e.processPath=t.path;e.processEvidenceId=t.processEvidenceId;e.runtimeArchitecture=t.runtimeArchitecture;
            e.bindingId=b.bindingId;e.api=b.api;e.apiCandidates=b.apiCandidates;e.apiModule=b.apiModule;e.implementationModule=b.implementationModule;e.implementationModulePath=b.implementationModulePath;
            e.callerAddress=address(i);e.callerModule="probe.dll";e.callerModulePath=callerPath;e.callerRva=address(0);e.callerGeneration=0;e.callerStatus=CallerStatus::matched;e.timezoneContext=TimezoneContext::system_default_requested;
            e.provenance={descriptorId(descriptor),descriptor.agentBuildHash,specVersion,t.processEvidenceId,b.bindingId};
            ++sent;stopped=model.accept(EventBatch{t.processId,i,{e}},"2026-10-03T04:00:00.600Z");if(stopped)break;
        }
        if(!stopped || stopped->code!=FailureCode::trace_budget_exceeded)throw std::runtime_error("Expected existing raw/normalized stop was not reached");
        window.window.activeUntil="2026-10-03T04:00:00.800Z";window.window.complete=false;window.status=BindingStatus::partial;window.reasonCodes={FailureCode::trace_budget_exceeded};
        if(!model.events().empty()){window.window.sequenceFirst=model.events().front().entry.sequence;window.window.sequenceLast=model.events().back().entry.sequence;}
        accept(model,window);model.finish(CleanupStatus::complete);
        TraceReportContext context;context.model=&model;context.request=&request;context.backend=&descriptor;context.frozen=&frozen;context.cleanup.status=CleanupStatus::complete;context.cleanup.affectedProcessIds={t.processId};
        context.startedAt="2026-10-03T04:00:00.000Z";context.completedAt="2026-10-03T04:00:01.000Z";context.recordingStartedAt="2026-10-03T04:00:00.100Z";context.recordingEndedAt="2026-10-03T04:00:00.800Z";
        const auto trace=traceReportValue(context);const auto acceptedCount=model.events().size();
        result["sentRecords"]=sent;result["acceptedRecords"]=acceptedCount;result["bindings"]=model.bindings().size();result["normalizedBytes"]=model.normalizedBufferBytes();
        result["rawJsonBytes"]=trace.at("events").dump().size();result["bindingJsonBytes"]=trace.at("bindings").dump().size();result["aggregateJsonBytes"]=trace.at("aggregates").dump().size();result["traceJsonBytes"]=trace.dump().size();
        result["existingBudgetStop"]={{"code",codeName(stopped->code)},{"message",stopped->message}};
        bool rejected=false;try{const auto report=finalizeTraceReport(prior,context);result["producerReturnedResult"]=true;result["returnedSize"]=report.report.dump().size();}
        catch(const std::exception& e){result["producerReturnedResult"]=false;result["producerException"]=e.what();rejected=std::string(e.what())=="Trace appended JSON hard limit";}
        result["oldFactsUnchanged"]=sha256(prior.report.dump())==priorHash;result["modelFactsRetained"]=model.events().size()==acceptedCount;
        result["rootIdentitySource"]="actual current self Observer; all trace registrations/events are synthetic TEST_SEAM inputs";
        result["status"]=rejected?"REPORT_ADMISSION_GAP_PROVEN":"BOUNDARY_GAP_NOT_ESTABLISHED";
        if(model.normalizedBufferBytes()>32*1024*1024 || result.at("rawJsonBytes").get<std::size_t>()>16*1024*1024 || !result.at("oldFactsUnchanged").get<bool>())throw std::runtime_error("Probe precondition out of scope");
        std::cout<<result.dump(2)<<'\n';return rejected?0:1;
    }catch(const std::exception& e){result["status"]="PROBE_ERROR";result["error"]=e.what();std::cout<<result.dump(2)<<'\n';return 2;}
}
