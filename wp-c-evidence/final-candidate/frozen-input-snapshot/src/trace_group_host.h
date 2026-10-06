#pragma once
// Internal orchestration; normalized notices use the existing SessionModel.
// No public backend path/profile/script or arbitrary target function interface.
#include "trace_selection.h"
#include "trace_worker_client.h"
#include "trace_aggregate.h"
#include "trace_initial_barrier.h"
#include "trace_driver_failure.h"
#include "trace_backend_asset.h"
#include "trace_report_admission.h"
#include <memory>

namespace analyzer::trace {
#ifdef ANALYZER_TESTING
struct GroupHostTestHooks {
    std::function<void(const char*,const Json&)> milestone;
    std::function<void(const TargetIdentity&)> afterAttemptBeforeAck;
    std::function<bool()> stopRequested;
};
#endif
class TraceGroupHost {
public:
    TraceGroupHost(FrozenSelection frozen,Scope scope,const std::wstring& workerBinary,const std::filesystem::path& evidence,Limits limits={},
                   std::function<bool()> cancelled={},std::function<void(const std::string&)> ready={},const Json* reportPrior=nullptr)
        :frozen_(std::move(frozen)),evidence_(evidence),cancelled_(std::move(cancelled)),readyCallback_(std::move(ready)),startedAt_(now()) {
        using namespace workerclient;
        for(const auto& lease:frozen_.leases)held_.emplace(lease.identity->id,lease.identity);
        const auto guid=randomHex();
        request_.sessionId="trace:"+guid.substr(0,8)+"-"+guid.substr(8,4)+"-"+guid.substr(12,4)+"-"+guid.substr(16,4)+"-"+guid.substr(20);
        request_.nonce=randomHex();request_.rootProcessId=frozen_.candidates.at(0).processId;request_.scope=scope;request_.targets=frozen_.attemptQueue;
        request_.limits=limits;
#ifdef ANALYZER_TRACE_EXPECTED_WORKER_HASH
        requireFixedWorkerAsset(workerBinary,ANALYZER_TRACE_EXPECTED_WORKER_HASH);
#else
        throw std::runtime_error("BACKEND_POLICY_REJECTED: fixed worker build metadata not compiled");
#endif
        worker_=std::make_unique<Worker>(workerBinary,request_.sessionId,request_.nonce,evidence_);
        worker_->send("describe");const auto frame=worker_->receive(2000);const auto& d=frame.at("body");
        check(frame.at("opcode")=="describe","PROTOCOL_ERROR: expected fixed descriptor");requireFixedDescriptor(d);
        descriptor_={"frida",d.at("version").get<std::string>(),digest(workerBinary),"analyzer-observe-only-1","x64",
                     {Architecture::x64},{Architecture::x64,Architecture::x86},{"api_entry","caller_module","existing_targets"},d.at("agentSourceHash").get<std::string>()};
        model_=std::make_unique<SessionModel>(request_,frozen_.candidates,descriptor_);worker_->ack();
        if(reportPrior){
            TraceReportContext c;c.model=model_.get();c.request=&request_;c.backend=&descriptor_;c.frozen=&frozen_;c.startedAt=startedAt_;
            for(const auto& cycle:reportPrior->at("runtimeObservation").at("cycles"))if(cycle.at("index")==frozen_.observerCycle)c.selectionIncomplete=cycle.at("status")!="complete";
            reportAdmission_=installN9ReportAdmission(*model_,*reportPrior,c);
        }
        worker_->idle=[this] {
            if(!stopping_ && WaitForSingleObject(held_.at(request_.rootProcessId)->handle.h,0)==WAIT_OBJECT_0)stop(StopReason::parent_exit);
            if(!stopping_ && worker_->deadlines.durationDue(workerclient::Clock::now(),request_.limits.durationMs))stop(StopReason::duration_elapsed);
            if(!stopping_ && cancelled_ && cancelled_())stop(StopReason::cancelled);
#ifdef ANALYZER_TESTING
            if(!stopping_ && hooks.stopRequested && hooks.stopRequested())stop(StopReason::cancelled);
#endif
        };
    }
#ifdef ANALYZER_TESTING
    GroupHostTestHooks hooks;
#endif
    const SessionModel& model()const{return *model_;}
    const SessionRequest& request()const{return request_;}
    const FrozenSelection& frozen()const{return frozen_;}
    const BackendDescriptor& descriptor()const{return descriptor_;}
    const std::string& startedAt()const{return startedAt_;}
    const std::optional<std::string>& completedAt()const{return completedAt_;}
    const std::optional<std::string>& recordingStartedAt()const{return recordingStartedAt_;}
    const std::optional<std::string>& recordingEndedAt()const{return recordingEndedAt_;}
    const workerclient::CleanupTiming& cleanupTiming()const noexcept{return worker_->cleanupTiming;}
    const workerclient::TraceHostDeadlines& cleanupDeadlines()const noexcept{return worker_->deadlines;}
    CleanupResult cleanupResult()const {
        CleanupResult result;
        if(!completedAt_)return result;
        result.status=cleanup_.at("cleanupStatus")=="complete"?CleanupStatus::complete:CleanupStatus::unconfirmed;
        for(const auto& t:model_->targets())result.affectedProcessIds.push_back(t.identity.processId);
        if(result.status==CleanupStatus::unconfirmed)result.diagnostics.push_back({FailureCode::cleanup_unconfirmed,Stage::stop,{},{},{},"Owned worker cleanup was not confirmed within the absolute deadline"});
        return result;
    }
    DWORD workerPid()const{return GetProcessId(worker_->process.h);}
    bool closed()const{return closed_;}
    bool publicReportPolicyEnabled()const noexcept{return model_->outputAdmissionEnabled();}
    void reconcilePublicReport(const Json& report)const{if(reportAdmission_)reportAdmission_->reconcile(report);}
    void prepare() {
        Json targets=Json::array();
        for(const auto& t:request_.targets) {
            if(t.runtimeArchitecture!=Architecture::x64 && t.runtimeArchitecture!=Architecture::x86) {
                workerclient::accepted(model_->accept(TraceFailure{FailureCode::architecture_unsupported,Stage::prepare,t.processId,{},{},"Verified identity has unsupported runtime architecture"},now()));
                settled_.insert(t.processId);continue;
            }
            targets.push_back(identityJson(t));
        }
        if(targets.empty()){stop(StopReason::backend_error);return;}
        worker_->send("start",{{"phase","prepare"},{"profile","tz-core-1"},{"targets",targets}});
        while(!closed_ && settled_.size()<request_.targets.size())step();
    }
    void record() {
        if(closed_ || stopping_)return;
        if(ready_.empty()){stop(StopReason::backend_error);return;}
        workerclient::accepted(model_->startRecording({ready_.begin(),ready_.end()}));
        recorded_=true;worker_->send("start",{{"phase","record"}});
    }
    void stop(StopReason reason) {
        if(stopping_ || closed_)return;stopping_=true;worker_->deadlines.stopRequested(workerclient::Clock::now());model_->requestStop(reason);
        if(recordingStartedAt_ && !recordingEndedAt_)recordingEndedAt_=now();
#ifdef ANALYZER_TESTING
        if(hooks.milestone)hooks.milestone("stopRequested",{{"reason",reason==StopReason::duration_elapsed?"duration_elapsed":reason==StopReason::parent_exit?"parent_exit":reason==StopReason::cancelled?"cancelled":reason==StopReason::budget?"budget":"backend_error"}});
#endif
        worker_->send("stop");
    }
    void run(){if(closed_)return;worker_->checkCleanupProgress();while(!closed_)step();}
    void step() {
        try{stepFrame();}
        catch(const Json::exception&){throw std::runtime_error("PROTOCOL_ERROR: invalid normalized notice fields");}
    }
    void stepFrame() {
        using namespace workerclient;
        const auto frame=worker_->receive(stopping_?3000:10000);const auto op=frame.at("opcode").get<std::string>();
        const auto& body=frame.at("body");const auto received=now();
        if(op=="sessionStopped") {
            // Retain the actual notice; finalize once the owned worker exit is
            // checked within the same cleanup deadline by result().
            check(body.at("cleanupStatus")=="complete" || body.at("cleanupStatus")=="unconfirmed","PROTOCOL_ERROR: invalid cleanup status");
            check(body.at("reasonCode").is_string(),"PROTOCOL_ERROR: cleanup reason type");
            worker_->ack();closed_=true;cleanup_=body;return;
        }
        const auto id=body.at("processId").get<std::string>();const auto& target=targetFor(id);
        if(op=="attachAttemptStarted") {
            if(stopping_) {
                const auto code=rootStopped_?FailureCode::process_exited:FailureCode::trace_cancelled;
                accepted(model_->accept(TraceFailure{code,Stage::prepare,id,{},{},rootStopped_?"Root exited before remaining frozen attempt":"Stopped before remaining frozen attempt"},received));
                settled_.insert(id);worker_->ack({{"skipReason",codeName(code)}});return;
            }
            try{verifyIdentityLease(*held_.at(id));}
            catch(const Error& e){rejectPreflight(id,e,false);worker_->ack({{"skipReason",skipCode(id,e)}});if(id==request_.rootProcessId){rootStopped_=true;stop(StopReason::parent_exit);}return;}
            if(!acceptNotice(AttachAttemptStarted{id},received)){worker_->ack();return;}
#ifdef ANALYZER_TESTING
            if(hooks.afterAttemptBeforeAck)hooks.afterAttemptBeforeAck(target);
#endif
            try{verifyIdentityLease(*held_.at(id));}
            catch(const Error& e){rejectPreflight(id,e,true);worker_->ack({{"skipReason",skipCode(id,e)}});if(id==request_.rootProcessId){rootStopped_=true;stop(StopReason::parent_exit);}return;}
            worker_->ack();
        } else if(op=="ready") {
            if(stopping_) {
                const auto code=rootStopped_?FailureCode::process_exited:FailureCode::trace_cancelled;
                accepted(model_->accept(TraceFailure{code,Stage::prepare,id,{},{},"Stopped before initial registration ACK"},received));
                settled_.insert(id);ready_.erase(id);worker_->ack({{"bindings",Json::array()},{"skipReason",codeName(code)}});return;
            }
            try{verifyIdentityLease(*held_.at(id));}
            catch(const Error& e){rejectPreflight(id,e,true);worker_->ack({{"bindings",Json::array()},{"skipReason",skipCode(id,e)}});if(id==request_.rootProcessId){rootStopped_=true;stop(StopReason::parent_exit);}return;}
            std::vector<BindingRegistration> registrations;Json acknowledgments=Json::array();std::set<std::string> resolved;
            check(body.at("identityVerified")==true,"PROTOCOL_ERROR: unverified ready");
            for(const auto& item:body.at("bindings")) {
                auto b=registration(item.at("binding"),request_.sessionId);registrations.push_back(b);
                acknowledgments.push_back({{"token",item.at("token")},{"bindingId",b.bindingId}});
                if(b.resolution!=Resolution::unresolved)resolved.insert(b.bindingId);
            }
            if(!acceptNotice(Ready{id,true,registrations},received)){
                settled_.insert(id);worker_->ack({{"bindings",Json::array()}});return;
            }
            initialBarrier_.initialAccepted(id,resolved);worker_->ack({{"bindings",acknowledgments}});
            settled_.insert(id);ready_.insert(id);
        } else if(op=="bindingRegistered") {
            const auto b=registration(body.at("binding"),request_.sessionId);
            acceptNotice(BindingRegistered{id,b},received);
            // stop is enqueued BEFORE the existing late control ACK on refusal.
            // The pinned engine's stopRequested gate cannot accept/post a binding.
            worker_->ack({{"token",body.at("token")},{"bindingId",b.bindingId}});
        } else if(op=="coverage") {
            const auto c=normalizedCoverage(body);const bool acceptedCoverage=acceptNotice(c,received);worker_->ack();
            if(!acceptedCoverage)return;
            initialBarrier_.windowAccepted(id,c.bindingId,!c.window.activeUntil);
            announceRecording();
        } else if(op=="eventBatch") {
            EventBatch batch{id,frame.at("batchSequence").get<std::uint64_t>(),{}};
            for(const auto& raw:body.at("events")) {
                const auto found=model_->bindings().find(raw.at("bindingId").get<std::string>());
                check(found!=model_->bindings().end(),"PROTOCOL_ERROR: event before registration");
                const auto& binding=found->second.registration;
                batch.events.push_back(normalizeEntry(raw,request_,target,binding,descriptor_));
            }
            std::set<std::string> newlyObserved;
            for(const auto& e:batch.events)if(!model_->hasEvent(e.eventId))newlyObserved.insert(e.eventId);
            const auto error=model_->accept(batch,received);
            if(error && error->code!=FailureCode::trace_budget_exceeded)accepted(error);
            Json admitted=Json::array();
            for(const auto& e:batch.events)if(model_->hasEvent(e.eventId))
                admitted.push_back({{"bindingId",e.bindingId},{"sequence",e.sequence}});
            worker_->ack({{"accepted",admitted}});
            if(error)stop(StopReason::budget);
#ifdef ANALYZER_TESTING
            for(const auto& e:batch.events)if(model_->hasEvent(e.eventId) && newlyObserved.erase(e.eventId) && hooks.milestone)
                hooks.milestone("event",{{"processId",id},{"pid",target.pid},{"api",e.api?Json(*e.api):Json(nullptr)}});
#endif
        } else if(op=="loss") {
            check(body.at("droppedKnown").is_null() || body.at("droppedKnown").is_number_unsigned(),"PROTOCOL_ERROR: loss counter type");
            check(body.at("internalSuppressed").is_number_unsigned(),"PROTOCOL_ERROR: suppressed counter type");
            const auto known=body.at("droppedKnown").is_null()?std::optional<std::uint64_t>{}:std::optional(body.at("droppedKnown").get<std::uint64_t>());
            std::vector<FailureCode> reasons;
            if(body.contains("reasonCodes"))for(const auto& code:body.at("reasonCodes"))reasons.push_back(failure({{"code",code},{"stage","collect"},{"processId",id},{"message","actual loss reason"}}).code);
            acceptNotice(Loss{id,known,body.at("lossUnknown").get<bool>(),body.at("internalSuppressed").get<std::uint64_t>(),reasons},received);worker_->ack();
        } else if(op=="error") {
            const auto error=failure(body);const bool acceptedError=acceptNotice(error,received);settled_.insert(id);
            if(!acceptedError){worker_->ack();return;}
            if(error.bindingId && (error.code==FailureCode::hook_install_failed || error.code==FailureCode::api_unavailable))initialBarrier_.bindingFailed(id,*error.bindingId);
            else ready_.erase(id);
            worker_->ack();
            announceRecording();
            if(error.code==FailureCode::trace_budget_exceeded)stop(StopReason::budget);
            if(body.at("message").get<std::string>().find("Target crash observed")!=std::string::npos)stop(StopReason::backend_error);
        } else if(op=="processStopped") {
            check(body.at("reasonCode")=="PROCESS_EXITED","process stop reason");
            acceptNotice(ProcessStopped{id,FailureCode::process_exited},received);
            settled_.insert(id);ready_.erase(id);worker_->ack();if(id==request_.rootProcessId){rootStopped_=true;stop(StopReason::parent_exit);}
            announceRecording();
        } else throw std::runtime_error("PROTOCOL_ERROR: unknown normalized notice");
    }
    static Json identityJson(const TargetIdentity& t) {
        return {{"processId",t.processId},{"pid",t.pid},{"creationTimeTicks",t.creationTimeTicks},{"path",t.path},
            {"processEvidenceId",t.processEvidenceId},{"runtimeArchitecture",t.runtimeArchitecture==Architecture::x64?"x64":t.runtimeArchitecture==Architecture::x86?"x86":"unsupported"}};
    }
    Json failureResult(const std::string& error) {
        worker_->observeCleanupExpiry(); // containment before any failure/model work
        std::optional<std::string> cleanupError;
        if(!worker_->cleanupOutcomeReturned() && !closed_ && WaitForSingleObject(worker_->process.h,0)==WAIT_TIMEOUT) {
            try{if(!stopping_)stop(StopReason::backend_error);run();}
            catch(const std::exception& e){cleanupError=e.what();}
        }
        // Backend outcome and owned containment precede all model/report work.
        // In particular, an expired receive has already returned this outcome;
        // it must not enter run()/finish a second time before closing the Job.
        const bool confirmed=!worker_->cleanupOutcomeReturned() && closed_ && !cleanup_.is_null() && cleanup_.at("cleanupStatus")=="complete" &&
            WaitForSingleObject(worker_->process.h,0)==WAIT_OBJECT_0;
        const auto outcome=worker_->finishCleanup(confirmed);
        if(!worker_->cleanupTiming.resultReturned)worker_->cleanupTiming.resultReturned=workerclient::Clock::now();
        if(outcome!=CleanupStatus::complete)cleanup_={{"cleanupStatus","unconfirmed"},{"reasonCode","CLEANUP_UNCONFIRMED"}};
        const auto beforeJobClose=worker_->exitObservation();
        // Keep the first driver cause even when cleanup also fails.
        workerclient::accepted(retainDriverFailure(*model_,error,now()));
        if(model_->lifecycle()!=Lifecycle::closed) {
            // No fabricated sessionStopped or coverage close. finish retains open
            // windows as incomplete and produces the existing legal final partition.
            model_->finish(outcome);closed_=true;
            if(outcome!=CleanupStatus::complete)cleanup_={{"cleanupStatus","unconfirmed"},{"reasonCode","CLEANUP_UNCONFIRMED"}};
        }
        // Only the exact owned worker is contained here; targets never join this Job.
        // Close on failed cleanup, including a real unconfirmed shutdown notice.
        auto out=result(false);out["driverStatus"]="FAIL";out["error"]=error;
        if(cleanupError)out["cleanupDriverError"]=*cleanupError;
        out["driverFailure"]={{"code",workerclient::driverFailureCode(error)},{"message",error}};
        out["workerObservationAfterCleanupOutcome"]=beforeJobClose;
        out["workerObservation"]=worker_->exitObservation();return out;
    }
    Json result(bool requireComplete=true) {
        using namespace workerclient;
        if(requireComplete) {
            const auto outcome=worker_->finishStoppedWorker(closed_,closed_ && cleanup_.at("cleanupStatus")=="complete");
            if(outcome!=CleanupStatus::complete) {
                cleanup_={{"cleanupStatus","unconfirmed"},{"reasonCode","CLEANUP_UNCONFIRMED"}};
                throw std::runtime_error("worker cleanup exit timeout");
            }
        }
        DWORD exit=STILL_ACTIVE;check(GetExitCodeProcess(worker_->process.h,&exit),"worker exit query");
        if(!closed_)cleanup_={{"cleanupStatus","unconfirmed"},{"reasonCode","CLEANUP_UNCONFIRMED"}};
        if(model_->lifecycle()!=Lifecycle::closed && closed_)model_->finish(cleanup_.at("cleanupStatus")=="complete"?CleanupStatus::complete:CleanupStatus::unconfirmed);
        if(model_->lifecycle()==Lifecycle::closed && !completedAt_)completedAt_=now();
        Json out{{"driverStatus","PASS"},{"snapshotIsFinal",model_->lifecycle()==Lifecycle::closed},{"workerPid",workerPid()},{"workerExitCode",exit},{"cleanup",cleanup_},
                 {"traceStatus",model_->status()==SessionStatus::complete?"complete":model_->status()==SessionStatus::partial?"partial":"failed"},
                 {"sessionId",request_.sessionId},{"targets",Json::array()},{"excluded",Json::array()},{"events",Json::array()},
                 {"bindings",Json::array()},{"diagnostics",Json::array()},{"survival",Json::array()}};
        for(const auto& t:model_->targets()) {
            auto row=identityJson(t.identity);row["status"]=t.status==TargetStatus::recorded?"recorded":t.status==TargetStatus::partial?"partial":"failed";
            row["reasonCodes"]=Json::array();for(auto code:t.reasonCodes)row["reasonCodes"].push_back(codeName(code));out["targets"].push_back(row);
        }
        for(const auto& t:model_->excluded()){auto row=identityJson(t.identity);row["reasonCode"]=codeName(t.reasonCode);out["excluded"].push_back(row);}
        for(const auto& e:model_->events())out["events"].push_back({{"eventId",e.entry.eventId},{"sessionId",e.entry.sessionId},{"processId",e.entry.processId},{"pid",e.entry.pid},
            {"creationTimeTicks",e.entry.creationTimeTicks},{"path",e.entry.processPath},{"processEvidenceId",e.entry.processEvidenceId},{"tid",e.entry.tid},
            {"api",e.entry.api?Json(*e.entry.api):Json(nullptr)},{"apiCandidates",e.entry.apiCandidates},{"apiModule",e.entry.apiModule?Json(*e.entry.apiModule):Json(nullptr)},
            {"bindingId",e.entry.bindingId},{"implementationModule",e.entry.implementationModule?Json(*e.entry.implementationModule):Json(nullptr)},
            {"implementationModulePath",e.entry.implementationModulePath?Json(*e.entry.implementationModulePath):Json(nullptr)},
            {"callerAddress",e.entry.callerAddress?Json(*e.entry.callerAddress):Json(nullptr)},{"callerRva",e.entry.callerRva?Json(*e.entry.callerRva):Json(nullptr)},
            {"callerModule",e.entry.callerModule?Json(*e.entry.callerModule):Json(nullptr)},{"callerModulePath",e.entry.callerModulePath?Json(*e.entry.callerModulePath):Json(nullptr)},
            {"callerGeneration",e.entry.callerGeneration?Json(*e.entry.callerGeneration):Json(nullptr)},{"callerReason",e.entry.callerReason?Json(*e.entry.callerReason):Json(nullptr)},
            {"callerStatus",e.entry.callerStatus==CallerStatus::matched?"matched":e.entry.callerStatus==CallerStatus::unknown?"unknown":"failed"},
            {"timezoneContext",contextName(e.entry.timezoneContext)},{"observedAt",e.entry.observedAt},{"sequence",e.entry.sequence},{"receivedAt",e.receivedAt},
            {"provenance",{{"backendDescriptorId",e.entry.provenance.backendDescriptorId},{"agentBuildHash",e.entry.provenance.agentBuildHash},
                {"traceSpecVersion",e.entry.provenance.traceSpecVersion},{"processEvidenceId",e.entry.provenance.processEvidenceId},{"bindingId",e.entry.provenance.bindingId}}}});
        out["aggregates"]=Json::array();
        for(const auto& a:aggregateTrace(*model_))out["aggregates"].push_back({{"aggregateId",a.aggregateId},{"sessionId",a.sessionId},
            {"processId",a.processId},{"tid",a.tid},{"bindingId",a.bindingId},{"api",a.api?Json(*a.api):Json(nullptr)},
            {"eventIds",a.eventIds},{"count",a.count},{"countMeaning",a.countMeaning},{"evidenceId",a.evidenceId},
            {"coverageStatus",a.coverageStatus==AggregateCoverage::complete?"complete":a.coverageStatus==AggregateCoverage::partial?"partial":"unknown"}});
        for(const auto& [id,b]:model_->bindings()) {
            Json row{{"bindingId",id},{"processId",b.registration.processId},{"api",b.registration.api?Json(*b.registration.api):Json(nullptr)},
                {"processEvidenceId",b.registration.processEvidenceId},{"generation",b.registration.generation},{"terminal",b.terminal},{"windows",Json::array()}};
            for(const auto& w:b.windows)row["windows"].push_back({{"activeFrom",w.activeFrom},{"activeUntil",w.activeUntil?Json(*w.activeUntil):Json(nullptr)},
                {"complete",w.complete},{"sequenceFirst",w.sequenceFirst?Json(*w.sequenceFirst):Json(nullptr)},{"sequenceLast",w.sequenceLast?Json(*w.sequenceLast):Json(nullptr)}});
            out["bindings"].push_back(row);
        }
        for(const auto& e:model_->diagnostics())out["diagnostics"].push_back({{"code",codeName(e.code)},{"message",e.message},{"processId",e.processId?Json(*e.processId):Json(nullptr)}});
        out["losses"]=Json::array();
        for(const auto& l:model_->losses())out["losses"].push_back({{"processId",l.processId},{"droppedKnown",l.droppedKnown?Json(*l.droppedKnown):Json(nullptr)},
            {"lossUnknown",l.lossUnknown},{"internalSuppressed",l.internalSuppressed}});
        for(const auto& [id,lease]:held_) {
            const bool alive=WaitForSingleObject(lease->handle.h,0)==WAIT_TIMEOUT;
            if(alive)verifyIdentityLease(*lease);
            out["survival"].push_back({{"processId",id},{"pid",lease->pid},{"alive",alive}});
        }
        if(requireComplete)check(exit==0 && cleanup_.at("cleanupStatus")=="complete","cleanup unconfirmed");return out;
    }
private:
    bool acceptNotice(const BackendNotice& notice,const std::string& received){
        const auto error=model_->accept(notice,received);
        if(error && error->code==FailureCode::trace_budget_exceeded && reportAdmission_){stop(StopReason::budget);return false;}
        workerclient::accepted(error);return true;
    }
    const TargetIdentity& targetFor(const std::string& id)const {
        const auto t=std::find_if(request_.targets.begin(),request_.targets.end(),[&](const auto& t){return t.processId==id;});
        workerclient::check(t!=request_.targets.end(),"PROTOCOL_ERROR: notice outside frozen attempt queue");return *t;
    }
    std::string skipCode(const std::string& id,const Error& e)const {
        return e.code=="PROCESS_EXITED" && id!=request_.rootProcessId?"CHILD_DISAPPEARED":e.code;
    }
    void rejectPreflight(const std::string& id,const Error& e,bool attempted) {
        const auto code=e.code=="PROCESS_EXITED"?(id!=request_.rootProcessId && !attempted?FailureCode::child_disappeared:FailureCode::process_exited):
            e.code=="ARCHITECTURE_UNSUPPORTED"?FailureCode::architecture_unsupported:e.code=="TARGET_IDENTITY_MISMATCH"?FailureCode::target_identity_mismatch:FailureCode::identity_unverified;
        workerclient::accepted(model_->accept(TraceFailure{code,Stage::identity,id,{},e.native?std::optional<std::uint32_t>(e.native):std::nullopt,e.what()},now()));settled_.insert(id);ready_.erase(id);
    }
    void announceRecording() {
        if(announced_ || !recorded_ || ready_.empty())return;
        if(!initialBarrier_.complete(ready_))return;
        announced_=true;worker_->deadlines.barrierEstablished(workerclient::Clock::now());
        recordingStartedAt_=now();if(readyCallback_)readyCallback_(request_.sessionId);
#ifdef ANALYZER_TESTING
        if(hooks.milestone)hooks.milestone("recording",{{"workerPid",workerPid()},{"sessionId",request_.sessionId}});
#endif
    }
    FrozenSelection frozen_;std::filesystem::path evidence_;SessionRequest request_;BackendDescriptor descriptor_;
    std::unique_ptr<workerclient::Worker> worker_;std::unique_ptr<SessionModel> model_;
    std::shared_ptr<ReportAdmission> reportAdmission_;
    std::map<std::string,std::shared_ptr<const ProcessIdentityLease>> held_;
    std::set<std::string> settled_,ready_;InitialCoverageBarrier initialBarrier_;
    bool stopping_=false,recorded_=false,closed_=false,announced_=false;
    bool rootStopped_=false;
    std::function<bool()> cancelled_;
    std::function<void(const std::string&)> readyCallback_;
    std::string startedAt_;
    std::optional<std::string> completedAt_,recordingStartedAt_,recordingEndedAt_;
    Json cleanup_;
};
}
