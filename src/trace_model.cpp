#include "trace_model.h"
#include "trace_raw_bytes.h"
#include "trace_transaction.h"
#include <algorithm>
#include <charconv>
#include <limits>
#include <set>
#include <stdexcept>
#include <type_traits>

namespace analyzer::trace {
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
void n9ReadyModelMarker(const char*,const SessionModel*,const void*) noexcept;
#endif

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
        a.apiModule==b.apiModule;
}
// Conservative owned-buffer accounting on the pinned MSVC ABI. Inline storage
// is charged by sizeof(container element); non-SSO storage includes allocation
// slack. Tree nodes receive128bytes in addition to their value. This is an
// upper accounting charge, not a claim to measure total process Private Bytes.
std::size_t heap(const std::string& s){return s.capacity()>15?s.capacity()+1+64:0;}
std::size_t heap(const std::optional<std::string>& s){return s?heap(*s):0;}
std::size_t heap(const std::vector<std::string>& xs){std::size_t n=xs.capacity()*sizeof(std::string)+(xs.capacity()?64:0);for(const auto& s:xs)n+=heap(s);return n;}
std::size_t heap(const TargetIdentity& t){return heap(t.processId)+heap(t.creationTimeTicks)+heap(t.path)+heap(t.processEvidenceId);}
std::size_t heap(const BindingRegistration& b){
    std::size_t n=heap(b.bindingId)+heap(b.processId)+heap(b.processEvidenceId)+heap(b.api)+heap(b.apiCandidates)+heap(b.apiModule)+
        heap(b.exportModule)+heap(b.exportModulePath)+heap(b.implementationModule)+heap(b.implementationModulePath)+heap(b.address)+
        b.forwarderChain.capacity()*sizeof(Forwarder)+(b.forwarderChain.capacity()?64:0);
    for(const auto& f:b.forwarderChain)n+=heap(f.module)+heap(f.symbol)+heap(f.forwarderTarget);return n;
}
std::size_t heap(const EventEntry& e){return heap(e.eventId)+heap(e.sessionId)+heap(e.observedAt)+heap(e.sequence)+heap(e.processId)+heap(e.creationTimeTicks)+
    heap(e.processPath)+heap(e.processEvidenceId)+heap(e.bindingId)+heap(e.api)+heap(e.apiCandidates)+heap(e.apiModule)+heap(e.implementationModule)+
    heap(e.implementationModulePath)+heap(e.callerAddress)+heap(e.callerModule)+heap(e.callerModulePath)+heap(e.callerRva)+heap(e.callerReason)+
    heap(e.provenance.backendDescriptorId)+heap(e.provenance.agentBuildHash)+heap(e.provenance.traceSpecVersion)+heap(e.provenance.processEvidenceId)+heap(e.provenance.bindingId);}
}
std::size_t SessionModel::normalizedBufferBytes()const {
    // Preserve the sealed disabled-path inline charge. Enabled policy owns and
    // charges its added pointer, scalar metadata and outstanding allocation receipt.
    std::size_t n=sizeof(*this)-sizeof(outputAdmission_)+heap(order_)+heap(request_.sessionId)+heap(request_.nonce)+heap(request_.rootProcessId)+
        request_.targets.capacity()*sizeof(TargetIdentity)+heap(descriptor_.name)+heap(descriptor_.version)+heap(descriptor_.buildId)+
        heap(descriptor_.policyId)+heap(descriptor_.hostArchitecture)+heap(descriptor_.agentBuildHash)+heap(descriptor_.features)+
        events_.capacity()*sizeof(TraceEvent)+diagnostics_.capacity()*sizeof(TraceFailure)+losses_.capacity()*sizeof(Loss);
    for(const auto& t:request_.targets)n+=heap(t);
    for(const auto& row:targets_)n+=sizeof(row)+128+heap(row.first)+heap(row.second.identity)+row.second.reasons.capacity()*sizeof(FailureCode);
    for(const auto& row:bindings_) {
        n+=sizeof(row)+128+heap(row.first)+heap(row.second.registration)+row.second.windows.capacity()*sizeof(CoverageWindow);
        for(const auto& w:row.second.windows)n+=heap(w.activeFrom)+heap(w.activeUntil)+heap(w.sequenceFirst)+heap(w.sequenceLast);
    }
    for(const auto& e:events_)n+=heap(e.entry)+heap(e.receivedAt);
    for(const auto& row:eventIndex_)n+=sizeof(row)+128+heap(row.first);
    for(const auto& row:lastSequence_)n+=sizeof(row)+128+heap(row.first);
    for(const auto& d:diagnostics_)n+=heap(d.processId)+heap(d.bindingId)+heap(d.message);
    for(const auto& l:losses_)n+=heap(l.processId)+l.reasonCodes.capacity()*sizeof(FailureCode);
    if(outputAdmission_)n+=sizeof(outputAdmission_)+outputAdmission_->residentBytes()+outputAdmission_->pendingResidentBytes();
    return n;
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
void SessionModel::outputAdmission(std::shared_ptr<OutputAdmission> admission) {
    if(lifecycle_!=Lifecycle::preparing || !bindings_.empty() || !events_.empty())throw std::logic_error("Output policy must precede the first attempt");
    if(admission)admission->reset(*this);
    outputAdmission_=std::move(admission);
}
std::optional<TraceFailure> SessionModel::outputBudget(std::string process,std::optional<std::string> binding,const EventEntry* event,const char* message) {
    TraceFailure f{FailureCode::trace_budget_exceeded,Stage::collect,process,binding,{},message};
    outputAdmission_->discard();
    // One bounded session diagnostic, not one repeated large message per binding.
    const TraceFailure summary{f.code,f.stage,{},{},{},f.message};
    PreparedAppend<TraceFailure> diagnostic(diagnostics_,summary);
    std::optional<PreparedAppend<Loss>> loss;
    if(event)loss.emplace(losses_,Loss{process,0,true,0,{f.code}});
    std::vector<std::pair<std::vector<FailureCode>*,std::vector<FailureCode>>> reasons;
    for(const auto& id:order_){auto& r=targets_.at(id).reasons;auto copy=r;
        if(std::find(copy.begin(),copy.end(),f.code)==copy.end())copy.push_back(f.code);
        reasons.emplace_back(&r,std::move(copy));}
    // All model allocations precede the known-loss receipt commit.
    const auto known=event?outputAdmission_->refusedEvent(*event):std::optional<std::uint64_t>{};
    if(known){loss->candidate().droppedKnown=*known;loss->commit();}
    if(std::find(diagnostics_.begin(),diagnostics_.end(),summary)==diagnostics_.end())diagnostic.commit();
    for(auto& [destination,value]:reasons)destination->swap(value);
    if(lifecycle_!=Lifecycle::closed)lifecycle_=Lifecycle::stopping;
    incomplete_=true;outputAdmission_->changed(*this);return f;
}
std::optional<TraceFailure> SessionModel::reject(std::string message,std::optional<std::string> process,std::optional<std::string> binding) {
    TraceFailure failure{FailureCode::protocol_error,Stage::collect,process,binding,{},std::move(message)};
    if(outputAdmission_){
        PreparedAppend<TraceFailure> diagnostic(diagnostics_,failure);
        std::vector<FailureCode> reasons;TargetState* target=nullptr;
        if(process && targets_.contains(*process)){target=&targets_.at(*process);reasons=target->reasons;
            if(std::find(reasons.begin(),reasons.end(),failure.code)==reasons.end())reasons.push_back(failure.code);}
        diagnostic.commit();if(target)target->reasons.swap(reasons);incomplete_=true;outputAdmission_->changed(*this);return failure;
    }
    incomplete_=true;
    if (process) mark(*process,failure.code);
    diagnostics_.push_back(failure);
    if(outputAdmission_)outputAdmission_->changed(*this);
    return failure;
}
std::optional<TraceFailure> SessionModel::registerBinding(const BindingRegistration& b,std::map<std::string,BindingState>* preparation) {
    auto target=targets_.find(b.processId);
    if (target==targets_.end() || !target->second.attempted || target->second.stopped ||
        b.processEvidenceId!=target->second.identity.processEvidenceId || b.bindingId!=bindingId(request_.sessionId,b))
        return reject("Binding identity is not registered to this attempted target",b.processId,b.bindingId);
    if ((b.api && (b.apiCandidates.size()!=1 || b.apiCandidates.front()!=*b.api)) || (!b.api && b.apiCandidates.size()<2) ||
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
    if(preparation){auto it=preparation->find(b.bindingId);if(it!=preparation->end()){
        if(it->second.registration==b)return {};
        return reject("Binding ID reused with different registration",b.processId,b.bindingId);}}
    const auto count=std::count_if(bindings_.begin(),bindings_.end(),[&](const auto& row){return row.second.registration.processId==b.processId;})+
        (preparation?std::count_if(preparation->begin(),preparation->end(),[&](const auto& row){return row.second.registration.processId==b.processId;}):0);
    auto buffered=normalizedBufferBytes();constexpr std::size_t normalizedLimit=32*1024*1024-32*1024;
    if(preparation)for(const auto& [id,b]:*preparation)buffered+=sizeof(b)+sizeof(id)+heap(b.registration)+heap(id)+256;
    if(count>=64 || buffered>=normalizedLimit || sizeof(BindingState)+sizeof(std::string)+heap(b)+heap(b.bindingId)+256>normalizedLimit-buffered) {
        if(outputAdmission_)return outputBudget(b.processId,{},nullptr,"Binding/normalized owned-buffer limit reached");
        TraceFailure failure{FailureCode::trace_budget_exceeded,Stage::collect,b.processId,{},{},"Binding/normalized owned-buffer limit reached"};
        diagnostics_.push_back(failure);mark(b.processId,failure.code);requestStop(StopReason::budget);return failure;
    }
    std::optional<std::uint64_t> previous;
    for (const auto& [id,old]:bindings_) if (sameLogicalBinding(old.registration,b)) {
        if (!old.terminal) return reject("Reload before prior generation closed",b.processId,b.bindingId);
        previous=previous?std::max(*previous,old.registration.generation):old.registration.generation;
    }
    if(preparation)for(const auto& [id,old]:*preparation)if(sameLogicalBinding(old.registration,b)) {
        if(!old.terminal)return reject("Reload before prior generation closed",b.processId,b.bindingId);
        previous=previous?std::max(*previous,old.registration.generation):old.registration.generation;
    }
    if (previous && (*previous==std::numeric_limits<std::uint64_t>::max() || b.generation!=*previous+1))
        return reject("Reload must use next generation",b.processId,b.bindingId);
    // An unresolved description records availability, never a live generation.
    // Late load registers a new immutable description, including its actual path.
    BindingState state{b};
    state.terminal=b.resolution==Resolution::unresolved;
    if(preparation){preparation->emplace(b.bindingId,std::move(state));return {};}
    if(outputAdmission_){
        std::map<std::string,BindingState> allocation;allocation.emplace(b.bindingId,std::move(state));
        if(!outputAdmission_->binding(*this,b))return outputBudget(b.processId,{});
        if(normalizedBufferBytes()+sizeof(BindingState)+sizeof(std::string)+heap(b)+heap(b.bindingId)+256>normalizedLimit)return outputBudget(b.processId,{});
        bindings_.insert(allocation.extract(allocation.begin()));
    }else bindings_.emplace(b.bindingId,std::move(state));
    if(outputAdmission_)outputAdmission_->committed(*this);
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
    try{return std::visit([&](const auto& n)->std::optional<TraceFailure> {
        using T=std::decay_t<decltype(n)>;
        if constexpr (std::is_same_v<T,SessionStopped>) {
            if (n.cleanupStatus==CleanupStatus::not_run) return reject("Stop has no cleanup result");
            finish(n.cleanupStatus); return {};
        } else if constexpr (std::is_same_v<T,TraceFailure>) {
            const bool bindingFailure=n.bindingId && (n.code==FailureCode::api_unavailable || n.code==FailureCode::hook_install_failed);
            if(bindingFailure) {
                const auto b=bindings_.find(*n.bindingId);
                if(!n.processId || b==bindings_.end() || b->second.registration.processId!=*n.processId)
                    return reject("Binding failure outside accepted registration",n.processId,n.bindingId);
            }
            if (n.processId) {
                auto it=targets_.find(*n.processId);
                if (it==targets_.end()) return reject("Error outside frozen candidates",n.processId);
                if (n.code==FailureCode::attach_denied && !it->second.attempted) return reject("ATTACH_DENIED before attach attempt",n.processId);
            }
            if(outputAdmission_){
                PreparedAppend<TraceFailure> diagnostic(diagnostics_,n);
                std::vector<std::pair<std::vector<FailureCode>*,std::vector<FailureCode>>> reasons;
                for(const auto& id:order_)if((n.processId && id==*n.processId) || (!n.processId && !targets_.at(id).stopped)){
                    auto& r=targets_.at(id).reasons;auto copy=r;if(std::find(copy.begin(),copy.end(),n.code)==copy.end())copy.push_back(n.code);
                    reasons.emplace_back(&r,std::move(copy));}
                if(!outputAdmission_->notice(*this,notice))return outputBudget(n.processId.value_or(request_.rootProcessId),{});
                if(normalizedBufferBytes()+sizeof(n)+heap(n.message)+heap(n.processId)+heap(n.bindingId)+256>32*1024*1024-32*1024)return outputBudget(n.processId.value_or(request_.rootProcessId),{});
                if(bindingFailure){auto& b=bindings_.at(*n.bindingId);b.status=BindingStatus::failed;b.terminal=true;b.recording=false;}
                for(auto& [destination,value]:reasons)destination->swap(value);
                if(n.processId && !bindingFailure)targets_.at(*n.processId).stopped=true;
                diagnostic.commit();incomplete_=true;outputAdmission_->committed(*this);return {};
            }
            if(outputAdmission_ && !outputAdmission_->notice(*this,notice))return outputBudget(n.processId.value_or(request_.rootProcessId),{});
            if(bindingFailure){auto& b=bindings_.at(*n.bindingId);b.status=BindingStatus::failed;b.terminal=true;b.recording=false;}
            if(n.processId){mark(*n.processId,n.code);if(!bindingFailure)targets_.at(*n.processId).stopped=true;}
            else for(const auto& id:order_)if(!targets_.at(id).stopped)mark(id,n.code);
            diagnostics_.push_back(n); incomplete_=true;if(outputAdmission_)outputAdmission_->committed(*this);return {};
        } else {
            auto it=targets_.find(n.processId);
            if (it==targets_.end()) return reject("Notice outside frozen candidates",n.processId);
            auto& t=it->second;
            if constexpr (std::is_same_v<T,AttachAttemptStarted>) {
                if (lifecycle_!=Lifecycle::preparing && lifecycle_!=Lifecycle::attaching) return reject("Late attach attempt",n.processId);
                if (t.attempted || t.stopped || !t.reasons.empty()) return reject("Target not eligible for attempt",n.processId);
                if (t.identity.runtimeArchitecture!=Architecture::x64 && t.identity.runtimeArchitecture!=Architecture::x86)
                    return reject("Unverified architecture before attempt",n.processId);
                if(outputAdmission_ && !outputAdmission_->notice(*this,notice))return outputBudget(n.processId,{});
                t.attempted=true; lifecycle_=Lifecycle::attaching;if(outputAdmission_)outputAdmission_->committed(*this);return {};
            } else if constexpr (std::is_same_v<T,Ready>) {
                if (!t.attempted || t.ready || t.stopped || !n.identityVerified || lifecycle_!=Lifecycle::attaching)
                    return reject("Invalid or repeated ready",n.processId);
                if(outputAdmission_) {
                    // One original Ready transaction. Only not-yet-owned nodes
                    // are staged; no accepted registry/history is copied.
                    #if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
                    n9ReadyModelMarker("READY_PREPARE_ENTER",this,nullptr);
#endif
                    std::map<std::string,BindingState> allocation;
                    for(const auto& b:n.bindings){
                        if(b.processId!=n.processId)return reject("Ready process mismatch",n.processId);
                        if(auto error=registerBinding(b,&allocation))return error;
                    }
                    std::size_t owned=0;for(const auto& [id,b]:allocation)owned+=sizeof(b)+sizeof(id)+heap(b.registration)+heap(id)+256;
                    #if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
                    n9ReadyModelMarker("READY_STAGED_MAP",this,&allocation);
#endif
                    if(!outputAdmission_->ready(*this,n.bindings))return outputBudget(n.processId,{});
                    if(normalizedBufferBytes()+owned>32*1024*1024-32*1024)return outputBudget(n.processId,{});
                    #if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
                    n9ReadyModelMarker("READY_BEFORE_COMMIT",this,&allocation);
#endif
                    bindings_.merge(allocation);t.ready=true;
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
                    n9ReadyModelMarker("READY_MODEL_COMMITTED",this,&allocation);
#endif
                    outputAdmission_->committed(*this);
#if defined(ANALYZER_TESTING) && defined(ANALYZER_N9_READY_DIAGNOSTIC)
                    n9ReadyModelMarker("READY_AFTER_COMMIT",this,nullptr);
#endif
                    return {};
                }
                // A rejected ready must not leave a partially accepted initial registry.
                const auto before=bindings_;
                for (const auto& b:n.bindings) {
                    if (b.processId!=n.processId) { bindings_=before;return reject("Ready process mismatch",n.processId); }
                    if (auto error=registerBinding(b)) { bindings_=before;return error; }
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
                if (!t.acknowledged || t.stopped || state.terminal || state.registration.resolution==Resolution::unresolved || n.window.activeFrom.empty())
                    return reject("Coverage outside active generation",n.processId,n.bindingId);
                std::vector<FailureCode> preparedReasons;
                if(outputAdmission_) {
                    preparedReasons=t.reasons;
                    for(auto reason:n.reasonCodes)if(std::find(preparedReasons.begin(),preparedReasons.end(),reason)==preparedReasons.end())preparedReasons.push_back(reason);
                }
                if (!state.recording) {
                    if (lifecycle_!=Lifecycle::recording || n.window.activeUntil || n.window.complete || n.window.sequenceFirst || n.window.sequenceLast)
                        return reject("Invalid coverage opening",n.processId,n.bindingId);
                    if(outputAdmission_){
                        PreparedAppend<CoverageWindow> window(state.windows,n.window);
                        if(!outputAdmission_->coverage(*this,n))return outputBudget(n.processId,n.bindingId);
                        if(normalizedBufferBytes()+sizeof(CoverageWindow)+heap(n.window.activeFrom)+128>32*1024*1024-32*1024)return outputBudget(n.processId,n.bindingId);
                        window.commit();
                    }else state.windows.push_back(n.window);
                    state.recording=true; t.recorded=true;
                } else {
                    if (!n.window.activeUntil || n.window.activeFrom!=state.windows.back().activeFrom)
                        return reject("Invalid coverage closing",n.processId,n.bindingId);
                    std::optional<std::string> first,last;
                    for (const auto& e:events_) if (e.entry.bindingId==n.bindingId) { if (!first) first=e.entry.sequence; last=e.entry.sequence; }
                    if (first!=n.window.sequenceFirst || last!=n.window.sequenceLast) return reject("Coverage sequence range mismatch",n.processId,n.bindingId);
                    if(outputAdmission_){
                        CoverageWindow window=n.window;
                        if(!n.window.complete || n.status!=BindingStatus::active_window)if(n.reasonCodes.empty() && std::find(preparedReasons.begin(),preparedReasons.end(),FailureCode::api_unavailable)==preparedReasons.end())preparedReasons.push_back(FailureCode::api_unavailable);
                        if(!outputAdmission_->coverage(*this,n))return outputBudget(n.processId,n.bindingId);
                        if(normalizedBufferBytes()+heap(n.window.activeUntil)+heap(n.window.sequenceFirst)+heap(n.window.sequenceLast)>32*1024*1024-32*1024)return outputBudget(n.processId,n.bindingId);
                        std::swap(state.windows.back(),window);
                    }else state.windows.back()=n.window;
                    state.recording=false; state.terminal=true;
                    if (!n.window.complete || n.status!=BindingStatus::active_window) {
                        incomplete_=true;
                        if (n.reasonCodes.empty() && !outputAdmission_) mark(n.processId,FailureCode::api_unavailable);
                    }
                }
                state.status=n.status;
                if(outputAdmission_)t.reasons.swap(preparedReasons);
                else for (auto reason:n.reasonCodes) mark(n.processId,reason);
                if(outputAdmission_)outputAdmission_->committed(*this);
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
                    const auto priorSequence=outputAdmission_?(lastSequence_.contains(n.processId)?lastSequence_.at(n.processId):0):lastSequence_[n.processId];
                    if (!decimal(e.sequence,sequence) || !sequence || sequence<=priorSequence || !e.tid ||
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
                    std::size_t rawBytes=0;
                    try{rawBytes=rawEventValue({e,receivedAt}).dump().size();}
                    catch(const nlohmann::json::exception&){return reject("Invalid UTF8 raw event",n.processId,e.bindingId);}
                    const auto charge=rawBytes+(events_.empty()?0u:1u);
                    const auto growth=events_.size()==events_.capacity()?(std::max)(std::size_t(1),events_.capacity())*sizeof(TraceEvent)+64:0;
                    const auto owned=heap(e)+heap(receivedAt)+heap(e.eventId)+sizeof(std::pair<const std::string,std::size_t>)+256+growth;
                    const auto buffered=normalizedBufferBytes();constexpr std::size_t normalizedLimit=32*1024*1024-32*1024;
                    if (events_.size()>=request_.limits.maxEvents || rawBytes>16*1024 || charge>16*1024*1024-rawBytes_ ||
                        buffered>=normalizedLimit || owned>normalizedLimit-buffered) {
                        if(outputAdmission_)return outputBudget(n.processId,e.bindingId,&e,"Raw event count/UTF8 byte or normalized owned-buffer limit reached");
                        TraceFailure failure{FailureCode::trace_budget_exceeded,Stage::collect,n.processId,e.bindingId,{},"Raw event count/UTF8 byte limit reached"};
                        // This validated record was refused; additional records
                        // outside the retained prefix are not presumed exact.
                        if(outputAdmission_){if(const auto known=outputAdmission_->refusedEvent(e))losses_.push_back(Loss{n.processId,*known,true,0,{failure.code}});}
                        else losses_.push_back(Loss{n.processId,1,true,0,{failure.code}});
                        diagnostics_.push_back(failure); mark(n.processId,failure.code); requestStop(StopReason::budget); return failure;
                    }
                    if(outputAdmission_ && PreparedAppend<TraceEvent>::allocationBytes(events_)+owned>normalizedLimit-buffered)
                        return outputBudget(n.processId,e.bindingId,&e,"Raw event count/UTF8 byte or normalized owned-buffer limit reached");
                    if(outputAdmission_){
                        TraceEvent event{e,receivedAt};PreparedAppend<TraceEvent> storage(events_,event);
                        std::map<std::string,std::size_t> indexAllocation;indexAllocation.emplace(e.eventId,events_.size());
                        std::map<std::string,std::uint64_t> sequenceAllocation;
                        if(!lastSequence_.contains(n.processId))sequenceAllocation.emplace(n.processId,sequence);
                        if(!outputAdmission_->event(*this,event))return outputBudget(n.processId,e.bindingId,&e);
                        if(normalizedBufferBytes()+owned>normalizedLimit)return outputBudget(n.processId,e.bindingId,&e);
                        eventIndex_.insert(indexAllocation.extract(indexAllocation.begin()));
                        if(!sequenceAllocation.empty())lastSequence_.insert(sequenceAllocation.extract(sequenceAllocation.begin()));
                        else lastSequence_.at(n.processId)=sequence;
                        storage.commit();rawBytes_+=charge;
                    }else{eventIndex_.emplace(e.eventId,events_.size()); events_.push_back({e,receivedAt});rawBytes_+=charge; lastSequence_[n.processId]=sequence;}
                    if(outputAdmission_)outputAdmission_->committed(*this);
                }
                return {};
            } else if constexpr (std::is_same_v<T,Loss>) {
                if (!t.attempted) return reject("Loss before attempt",n.processId);
                if(outputAdmission_){
                    PreparedAppend<Loss> loss(losses_,n);auto reasons=t.reasons;
                    const auto add=[&](FailureCode c){if(std::find(reasons.begin(),reasons.end(),c)==reasons.end())reasons.push_back(c);};
                    const bool incomplete=n.lossUnknown || n.droppedKnown.value_or(0);
                    if(incomplete && n.reasonCodes.empty())add(FailureCode::protocol_error);
                    for(auto code:n.reasonCodes)add(code);
                    if(!outputAdmission_->notice(*this,notice))return outputBudget(n.processId,{});
                    if(normalizedBufferBytes()+sizeof(n)+heap(n.processId)+n.reasonCodes.capacity()*sizeof(FailureCode)+256>32*1024*1024-32*1024)return outputBudget(n.processId,{});
                    loss.commit();t.reasons.swap(reasons);incomplete_|=incomplete;outputAdmission_->committed(*this);return {};
                }
                if(outputAdmission_ && !outputAdmission_->notice(*this,notice))return outputBudget(n.processId,{});
                losses_.push_back(n);
                if (n.lossUnknown || n.droppedKnown.value_or(0)) {
                    incomplete_=true;
                    if (n.reasonCodes.empty()) mark(n.processId,FailureCode::protocol_error);
                }
                for (auto reason:n.reasonCodes) mark(n.processId,reason);
                if(outputAdmission_)outputAdmission_->committed(*this);
                return {};
            } else if constexpr (std::is_same_v<T,ProcessStopped>) {
                if(outputAdmission_){auto reasons=t.reasons;if(std::find(reasons.begin(),reasons.end(),n.reasonCode)==reasons.end())reasons.push_back(n.reasonCode);
                    if(!outputAdmission_->notice(*this,notice))return outputBudget(n.processId,{});
                    t.reasons.swap(reasons);t.stopped=true;incomplete_=true;outputAdmission_->committed(*this);return {};
                }
                if(outputAdmission_ && !outputAdmission_->notice(*this,notice))return outputBudget(n.processId,{});
                mark(n.processId,n.reasonCode); t.stopped=true; incomplete_=true;if(outputAdmission_)outputAdmission_->committed(*this);return {};
            }
        }
    },notice);}catch(...){if(outputAdmission_)outputAdmission_->discard();throw;}
}
void SessionModel::requestStop(StopReason reason) {
    if (lifecycle_==Lifecycle::closed || lifecycle_==Lifecycle::stopping) return;
    const auto code=reason==StopReason::cancelled?FailureCode::trace_cancelled:
        reason==StopReason::budget?FailureCode::trace_budget_exceeded:
        reason==StopReason::parent_exit?FailureCode::process_exited:FailureCode::backend_unavailable;
    if(outputAdmission_){
        std::vector<std::pair<std::vector<FailureCode>*,std::vector<FailureCode>>> reasons;
        for(const auto& id:order_)if(!targets_.at(id).attempted || reason!=StopReason::duration_elapsed){auto& r=targets_.at(id).reasons;auto copy=r;
            if(std::find(copy.begin(),copy.end(),code)==copy.end())copy.push_back(code);reasons.emplace_back(&r,std::move(copy));}
        for(auto& [destination,value]:reasons)destination->swap(value);
        lifecycle_=Lifecycle::stopping;incomplete_|=reason!=StopReason::duration_elapsed;outputAdmission_->changed(*this);return;
    }
    lifecycle_=Lifecycle::stopping;
    for (const auto& id:order_) if (!targets_.at(id).attempted || reason!=StopReason::duration_elapsed) mark(id,code);
    if (reason!=StopReason::duration_elapsed) incomplete_=true;
    if(outputAdmission_)outputAdmission_->changed(*this);
}
void SessionModel::finish(CleanupStatus cleanup) {
    if (lifecycle_==Lifecycle::closed) return;
    if(outputAdmission_){
        std::vector<std::pair<std::vector<FailureCode>*,std::vector<FailureCode>>> reasons;
        bool incomplete=cleanup!=CleanupStatus::complete;
        for(const auto& id:order_){auto& t=targets_.at(id);auto copy=t.reasons;
            const auto add=[&](FailureCode c){if(std::find(copy.begin(),copy.end(),c)==copy.end())copy.push_back(c);};
            if(!t.attempted && copy.empty())add(FailureCode::backend_unavailable);
            if(cleanup!=CleanupStatus::complete && t.attempted)add(FailureCode::cleanup_unconfirmed);
            for(const auto& [bid,b]:bindings_)if(b.registration.processId==id && !b.terminal && b.recording){add(FailureCode::cleanup_unconfirmed);incomplete=true;}
            reasons.emplace_back(&t.reasons,std::move(copy));}
        for(auto& [destination,value]:reasons)destination->swap(value);
        for(auto& [id,b]:bindings_)if(!b.terminal && b.recording){b.recording=false;b.terminal=true;b.status=BindingStatus::partial;}
        incomplete_|=incomplete;lifecycle_=Lifecycle::closed;outputAdmission_->changed(*this);return;
    }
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
    if(outputAdmission_)outputAdmission_->changed(*this);
}
SelectionProjection SessionModel::selectionProjection(const BackendNotice* candidate) const {
    SelectionProjection out;bool any=false,partial=incomplete_;
    for(const auto& id:order_){auto t=targets_.at(id);
        if(candidate)std::visit([&](const auto& n){using T=std::decay_t<decltype(n)>;
            const auto add=[&](FailureCode c){if(std::find(t.reasons.begin(),t.reasons.end(),c)==t.reasons.end())t.reasons.push_back(c);};
            if constexpr(std::is_same_v<T,TraceFailure>){if((n.processId && *n.processId==id) || (!n.processId && !t.stopped)){add(n.code);partial=true;}}
            else if constexpr(std::is_same_v<T,AttachAttemptStarted>){if(n.processId==id)t.attempted=true;}
            else if constexpr(std::is_same_v<T,Coverage>){if(n.processId==id){if(!bindings_.at(n.bindingId).recording)t.recorded=true;
                else if(!n.window.complete || n.status!=BindingStatus::active_window){partial=true;if(n.reasonCodes.empty())add(FailureCode::api_unavailable);}
                for(auto c:n.reasonCodes)add(c);}}
            else if constexpr(std::is_same_v<T,Loss>){if(n.processId==id){if(n.lossUnknown || n.droppedKnown.value_or(0)){partial=true;if(n.reasonCodes.empty())add(FailureCode::protocol_error);}for(auto c:n.reasonCodes)add(c);}}
            else if constexpr(std::is_same_v<T,ProcessStopped>){if(n.processId==id){add(n.reasonCode);partial=true;}}
        },*candidate);
        any|=t.recorded;partial|=!t.recorded || !t.reasons.empty();
        if(t.attempted)out.targets.push_back({t.identity,!t.recorded?TargetStatus::failed:t.reasons.empty()?TargetStatus::recorded:TargetStatus::partial,t.reasons});
        else out.excluded.push_back({t.identity,t.reasons.empty()?FailureCode::backend_unavailable:t.reasons.front()});
    }
    out.status=!any?SessionStatus::failed:partial?SessionStatus::partial:SessionStatus::complete;return out;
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
