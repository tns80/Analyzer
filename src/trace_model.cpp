#include "trace_model.h"
#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <stdexcept>
#include <type_traits>

namespace analyzer::trace {
namespace {
bool decimal(const std::string& text, std::uint64_t& value) {
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
    return error==std::errc{} && end==text.data()+text.size() && text==std::to_string(value);
}
bool address(const std::optional<std::string>& text) {
    return text && text->size()==18 && text->substr(0,2)=="0x" &&
        text->substr(2).find_first_not_of("0123456789abcdef")==std::string::npos;
}
bool sameLogicalBinding(const BindingRegistration& a,const BindingRegistration& b) {
    return a.processId==b.processId && a.api==b.api && a.apiCandidates==b.apiCandidates &&
        a.apiModule==b.apiModule && a.exportModulePath==b.exportModulePath;
}
}
SessionModel::SessionModel(SessionRequest request,std::vector<TargetIdentity> candidates,BackendDescriptor descriptor)
    :request_(std::move(request)),descriptor_(std::move(descriptor)) {
    if (auto error=validateRequest(request_)) throw std::invalid_argument(error->message);
    if (candidates.empty() || candidates.size()>128) throw std::invalid_argument("Invalid frozen candidate count");
    for (const auto& c:candidates) {
        if (!targets_.emplace(c.processId,TargetState{c}).second) throw std::invalid_argument("Duplicate frozen identity");
        order_.push_back(c.processId);
    }
    for (const auto& t:request_.targets) {
        auto it=targets_.find(t.processId);
        if (it==targets_.end() || it->second.identity!=t) throw std::invalid_argument("Queue identity outside frozen candidates");
    }
    if (request_.scope==Scope::root && candidates.size()!=1) throw std::invalid_argument("Root scope has extra candidates");
    // The caller constructs C from the retained Observer cycle, never from final report arrays.
    if (candidates.front().processId!=request_.rootProcessId) throw std::invalid_argument("Root must lead frozen queue");
    std::sort(candidates.begin()+1,candidates.end(),[](const auto& a,const auto& b) {
        return a.pid<b.pid || (a.pid==b.pid && a.creationTimeTicks.size()<b.creationTimeTicks.size()) ||
            (a.pid==b.pid && a.creationTimeTicks.size()==b.creationTimeTicks.size() && a.creationTimeTicks<b.creationTimeTicks);
    });
    if (request_.targets.size()!=std::min<std::size_t>(16,candidates.size())) throw std::invalid_argument("Queue must be frozen prefix");
    for (std::size_t i=0;i<request_.targets.size();++i)
        if (request_.targets[i]!=candidates[i]) throw std::invalid_argument("Queue order differs from frozen prefix");
    for (std::size_t i=request_.targets.size();i<candidates.size();++i) mark(candidates[i].processId,FailureCode::process_budget);
}
void SessionModel::mark(std::string process,FailureCode code) {
    auto it=targets_.find(process);
    if (it!=targets_.end() && std::find(it->second.reasons.begin(),it->second.reasons.end(),code)==it->second.reasons.end())
        it->second.reasons.push_back(code);
}
std::optional<TraceFailure> SessionModel::reject(std::string message,std::optional<std::string> process,std::optional<std::string> binding) {
    TraceFailure failure{FailureCode::protocol_error,Stage::collect,process,binding,{},std::move(message)};
    incomplete_=true;
    if (process) mark(*process,failure.code);
    diagnostics_.push_back(failure);
    return failure;
}
std::optional<TraceFailure> SessionModel::registerBinding(const BindingRegistration& b) {
    auto target=targets_.find(b.processId);
    if (target==targets_.end() || !target->second.attempted || target->second.stopped ||
        b.processEvidenceId!=target->second.identity.processEvidenceId || b.bindingId!=bindingId(request_.sessionId,b))
        return reject("Binding identity is not registered to this attempted target",b.processId,b.bindingId);
    if ((b.api && (b.apiCandidates.size()!=1 || b.apiCandidates.front()!=*b.api)) || (!b.api && b.apiCandidates.size()<2) ||
        !std::is_sorted(b.apiCandidates.begin(),b.apiCandidates.end()) ||
        std::adjacent_find(b.apiCandidates.begin(),b.apiCandidates.end())!=b.apiCandidates.end() ||
        std::any_of(b.apiCandidates.begin(),b.apiCandidates.end(),[](const auto& name){return name.empty();}) ||
        (b.address && !address(b.address)) || (b.resolution!=Resolution::unresolved && !b.address))
        return reject("Invalid binding resolution",b.processId,b.bindingId);
    if (b.resolution!=Resolution::unresolved && b.resolution!=Resolution::export_address &&
        b.resolution!=Resolution::forwarder_resolved && b.resolution!=Resolution::resolved_address_chain_unknown)
        return reject("Unknown resolution enum",b.processId,b.bindingId);
    auto existing=bindings_.find(b.bindingId);
    if (existing!=bindings_.end()) {
        if (existing->second.registration==b) return {};
        return reject("Binding ID reused with different registration",b.processId,b.bindingId);
    }
    std::optional<std::uint64_t> previous;
    for (const auto& [id,old]:bindings_) if (sameLogicalBinding(old.registration,b)) {
        if (!old.terminal) return reject("Reload before prior generation closed",b.processId,b.bindingId);
        previous=previous?std::max(*previous,old.registration.generation):old.registration.generation;
    }
    if (previous && (*previous==std::numeric_limits<std::uint64_t>::max() || b.generation!=*previous+1))
        return reject("Reload must use next generation",b.processId,b.bindingId);
    bindings_.emplace(b.bindingId,BindingState{b});
    return {};
}
std::optional<TraceFailure> SessionModel::startRecording(const std::vector<std::string>& ids) {
    if (lifecycle_!=Lifecycle::attaching) return reject("Start barrier outside preparation");
    std::set<std::string> unique;
    for (const auto& id:ids) {
        auto it=targets_.find(id);
        if (!unique.insert(id).second || it==targets_.end() || !it->second.ready || it->second.stopped)
            return reject("Start ACK without verified ready",id);
    }
    for (const auto& id:ids) targets_.at(id).acknowledged=true;
    lifecycle_=Lifecycle::recording;
    return {};
}
std::optional<TraceFailure> SessionModel::accept(const BackendNotice& notice,const std::string& receivedAt) {
    if (lifecycle_==Lifecycle::closed) return reject("Notice after close");
    return std::visit([&](const auto& n)->std::optional<TraceFailure> {
        using T=std::decay_t<decltype(n)>;
        if constexpr (std::is_same_v<T,SessionStopped>) {
            if (n.cleanupStatus==CleanupStatus::not_run) return reject("Stop has no cleanup result");
            finish(n.cleanupStatus); return {};
        } else if constexpr (std::is_same_v<T,TraceFailure>) {
            if (n.processId) {
                auto it=targets_.find(*n.processId);
                if (it==targets_.end()) return reject("Error outside frozen candidates",n.processId);
                if (n.code==FailureCode::attach_denied && !it->second.attempted) return reject("ATTACH_DENIED before attach attempt",n.processId);
                mark(*n.processId,n.code); it->second.stopped=true;
            } else for (const auto& id:order_) if (!targets_.at(id).stopped) mark(id,n.code);
            diagnostics_.push_back(n); incomplete_=true; return {};
        } else {
            auto it=targets_.find(n.processId);
            if (it==targets_.end()) return reject("Notice outside frozen candidates",n.processId);
            auto& t=it->second;
            if constexpr (std::is_same_v<T,AttachAttemptStarted>) {
                if (lifecycle_!=Lifecycle::preparing && lifecycle_!=Lifecycle::attaching) return reject("Late attach attempt",n.processId);
                if (t.attempted || t.stopped || !t.reasons.empty()) return reject("Target not eligible for attempt",n.processId);
                if (t.identity.runtimeArchitecture!=Architecture::x64 && t.identity.runtimeArchitecture!=Architecture::x86)
                    return reject("Unverified architecture before attempt",n.processId);
                t.attempted=true; lifecycle_=Lifecycle::attaching; return {};
            } else if constexpr (std::is_same_v<T,Ready>) {
                if (!t.attempted || t.ready || t.stopped || !n.identityVerified || lifecycle_!=Lifecycle::attaching)
                    return reject("Invalid or repeated ready",n.processId);
                // A rejected ready must not leave a partially accepted initial registry.
                const auto before=bindings_;
                for (const auto& b:n.bindings) {
                    if (b.processId!=n.processId) { bindings_=before; return reject("Ready process mismatch",n.processId); }
                    if (auto error=registerBinding(b)) { bindings_=before; return error; }
                }
                t.ready=true; return {};
            } else if constexpr (std::is_same_v<T,BindingRegistered>) {
                if (!t.acknowledged || t.stopped || lifecycle_!=Lifecycle::recording || n.processId!=n.binding.processId)
                    return reject("Dynamic binding outside recording target",n.processId,n.binding.bindingId);
                return registerBinding(n.binding);
            } else if constexpr (std::is_same_v<T,Coverage>) {
                auto b=bindings_.find(n.bindingId);
                if (b==bindings_.end() || b->second.registration.processId!=n.processId || b->second.registration.generation!=n.generation)
                    return reject("Coverage before registration or generation mismatch",n.processId,n.bindingId);
                auto& state=b->second;
                if (n.status!=BindingStatus::active_window && n.status!=BindingStatus::partial && n.status!=BindingStatus::unavailable && n.status!=BindingStatus::failed)
                    return reject("Unknown binding status",n.processId,n.bindingId);
                if (!t.acknowledged || t.stopped || state.terminal)
                    return reject("Coverage outside active generation",n.processId,n.bindingId);
                if (!n.window) {
                    if (state.recording || (n.status!=BindingStatus::unavailable && n.status!=BindingStatus::failed))
                        return reject("No-window coverage cannot close or claim recording",n.processId,n.bindingId);
                    state.status=n.status;state.terminal=true;state.reasonCodes=n.reasonCodes;
                    // UCRT absent from the target is outside applicable dynamic-export
                    // coverage. A present module's hook failure remains a real failure.
                    const bool absentCrt=n.status==BindingStatus::unavailable &&
                        state.registration.resolution==Resolution::unresolved &&
                        state.registration.apiModule=="ucrtbase.dll" && !state.registration.exportModulePath;
                    if (!absentCrt) {
                        incomplete_=true;
                        if(n.reasonCodes.empty())mark(n.processId,n.status==BindingStatus::failed?FailureCode::hook_install_failed:FailureCode::api_unavailable);
                        for(auto reason:n.reasonCodes)mark(n.processId,reason);
                    }
                    return {};
                }
                const auto& window=*n.window;
                if (state.registration.resolution==Resolution::unresolved || window.activeFrom.empty())
                    return reject("Unresolved or empty recording window",n.processId,n.bindingId);
                if (!state.recording) {
                    if (lifecycle_!=Lifecycle::recording || window.activeUntil || window.complete || window.sequenceFirst || window.sequenceLast)
                        return reject("Invalid coverage opening",n.processId,n.bindingId);
                    state.windows.push_back(window); state.recording=true; t.recorded=true;
                } else {
                    if (!window.activeUntil || window.activeFrom!=state.windows.back().activeFrom)
                        return reject("Invalid coverage closing",n.processId,n.bindingId);
                    std::optional<std::string> first,last;
                    for (const auto& e:events_) if (e.entry.bindingId==n.bindingId) { if (!first) first=e.entry.sequence; last=e.entry.sequence; }
                    if (first!=window.sequenceFirst || last!=window.sequenceLast) return reject("Coverage sequence range mismatch",n.processId,n.bindingId);
                    state.windows.back()=window; state.recording=false; state.terminal=true;
                    if (!window.complete || n.status!=BindingStatus::active_window) {
                        incomplete_=true;
                        if (n.reasonCodes.empty()) mark(n.processId,FailureCode::api_unavailable);
                    }
                }
                state.status=n.status;
                state.reasonCodes=n.reasonCodes;
                for (auto reason:n.reasonCodes) mark(n.processId,reason);
                return {};
            } else if constexpr (std::is_same_v<T,EventBatch>) {
                if (n.events.size()>256 || !n.batchSequence) return reject("Invalid normalized batch bounds",n.processId);
                for (const auto& e:n.events) {
                    auto duplicate=eventIndex_.find(e.eventId);
                    if (duplicate!=eventIndex_.end()) {
                        if (events_[duplicate->second].entry!=e || e.processId!=n.processId) return reject("Event ID content conflict",n.processId,e.bindingId);
                        continue; // Preserve the host's original receivedAt, even after unload.
                    }
                    auto b=bindings_.find(e.bindingId);
                    if (b==bindings_.end() || b->second.registration.processId!=n.processId || !b->second.recording || b->second.terminal ||
                        !t.acknowledged || t.stopped || (lifecycle_!=Lifecycle::recording && lifecycle_!=Lifecycle::stopping))
                        return reject("Event before registration/window or after unload",n.processId,e.bindingId);
                    const auto& identity=t.identity; const auto& registration=b->second.registration;
                    if ((e.callerStatus!=CallerStatus::matched && e.callerStatus!=CallerStatus::unknown && e.callerStatus!=CallerStatus::failed) ||
                        (e.timezoneContext!=TimezoneContext::system_default_requested && e.timezoneContext!=TimezoneContext::explicit_argument &&
                        e.timezoneContext!=TimezoneContext::not_applicable && e.timezoneContext!=TimezoneContext::unknown))
                        return reject("Unknown event enum",n.processId,e.bindingId);
                    std::uint64_t sequence=0;
                    if (!decimal(e.sequence,sequence) || !sequence || sequence<=lastSequence_[n.processId] || !e.tid ||
                        e.eventId!="te:"+request_.sessionId.substr(6)+":"+n.processId+":"+e.sequence || e.sessionId!=request_.sessionId ||
                        e.processId!=identity.processId || e.pid!=identity.pid || e.creationTimeTicks!=identity.creationTimeTicks ||
                        e.processPath!=identity.path || e.processEvidenceId!=identity.processEvidenceId || e.runtimeArchitecture!=identity.runtimeArchitecture ||
                        e.api!=registration.api || e.apiCandidates!=registration.apiCandidates || e.apiModule!=registration.apiModule ||
                        e.implementationModule!=registration.implementationModule || e.implementationModulePath!=registration.implementationModulePath ||
                        e.provenance.bindingId!=e.bindingId || e.provenance.processEvidenceId!=e.processEvidenceId ||
                        e.provenance.traceSpecVersion!=specVersion || e.provenance.backendDescriptorId!=descriptorId(descriptor_) ||
                        e.provenance.agentBuildHash!=descriptor_.agentBuildHash || e.observedAt.empty() || receivedAt.empty())
                        return reject("Invalid immutable event identity/provenance",n.processId,e.bindingId);
                    if (e.callerStatus==CallerStatus::matched ?
                        (!address(e.callerAddress) || !address(e.callerRva) || !e.callerModule || !e.callerModulePath || !e.callerGeneration || e.callerReason.has_value()) :
                        (e.callerModule || e.callerModulePath || e.callerRva || e.callerGeneration || !e.callerReason || (e.callerAddress && !address(e.callerAddress))))
                        return reject("Invalid caller normalization",n.processId,e.bindingId);
                    if (events_.size()>=request_.limits.maxEvents) {
                        TraceFailure failure{FailureCode::trace_budget_exceeded,Stage::collect,n.processId,e.bindingId,{},"Raw event limit reached"};
                        diagnostics_.push_back(failure); mark(n.processId,failure.code); requestStop(StopReason::budget); return failure;
                    }
                    eventIndex_.emplace(e.eventId,events_.size()); events_.push_back({e,receivedAt}); lastSequence_[n.processId]=sequence;
                }
                return {};
            } else if constexpr (std::is_same_v<T,Loss>) {
                if (!t.attempted) return reject("Loss before attempt",n.processId);
                losses_.push_back(n);
                if (n.lossUnknown || n.droppedKnown.value_or(0)) {
                    incomplete_=true;
                    if (n.reasonCodes.empty()) mark(n.processId,FailureCode::protocol_error);
                }
                for (auto reason:n.reasonCodes) mark(n.processId,reason);
                return {};
            } else if constexpr (std::is_same_v<T,ProcessStopped>) {
                mark(n.processId,n.reasonCode); t.stopped=true; incomplete_=true; return {};
            }
        }
    },notice);
}
void SessionModel::requestStop(StopReason reason) {
    if (lifecycle_==Lifecycle::closed || lifecycle_==Lifecycle::stopping) return;
    lifecycle_=Lifecycle::stopping;
    const auto code=reason==StopReason::cancelled?FailureCode::trace_cancelled:
        reason==StopReason::budget?FailureCode::trace_budget_exceeded:
        reason==StopReason::parent_exit?FailureCode::process_exited:FailureCode::backend_unavailable;
    for (const auto& id:order_) if (!targets_.at(id).attempted || reason!=StopReason::duration_elapsed) mark(id,code);
    if (reason!=StopReason::duration_elapsed) incomplete_=true;
}
void SessionModel::finish(CleanupStatus cleanup) {
    if (lifecycle_==Lifecycle::closed) return;
    for (auto& [id,b]:bindings_) if (!b.terminal && b.recording) {
        b.recording=false; b.terminal=true; b.status=BindingStatus::partial;
        mark(b.registration.processId,FailureCode::cleanup_unconfirmed); incomplete_=true;
    }
    for (const auto& id:order_) {
        auto& t=targets_.at(id);
        if (!t.attempted && t.reasons.empty()) mark(id,FailureCode::backend_unavailable);
        if (cleanup!=CleanupStatus::complete && t.attempted) mark(id,FailureCode::cleanup_unconfirmed);
    }
    if (cleanup!=CleanupStatus::complete) incomplete_=true;
    lifecycle_=Lifecycle::closed;
}
std::vector<TargetResult> SessionModel::targets() const {
    std::vector<TargetResult> result;
    for (const auto& id:order_) { const auto& t=targets_.at(id); if (t.attempted)
        result.push_back({t.identity,!t.recorded?TargetStatus::failed:t.reasons.empty()?TargetStatus::recorded:TargetStatus::partial,t.reasons}); }
    return result;
}
std::vector<ExcludedTarget> SessionModel::excluded() const {
    std::vector<ExcludedTarget> result;
    for (const auto& id:order_) { const auto& t=targets_.at(id); if (!t.attempted)
        result.push_back({t.identity,t.reasons.empty()?FailureCode::backend_unavailable:t.reasons.front()}); }
    return result;
}
SessionStatus SessionModel::status() const {
    bool any=false,partial=incomplete_;
    for (const auto& [id,t]:targets_) { any|=t.recorded; partial|=!t.recorded || !t.reasons.empty(); }
    return !any?SessionStatus::failed:partial?SessionStatus::partial:SessionStatus::complete;
}
}
