#pragma once
#include "trace_worker_bringup.h"
#include <set>
#include <algorithm>

namespace analyzer::worker {
// Private scheduling over the SAME per-target engine, fixed agent and shared local
// device. No child callbacks/gating, scripts/profile/address inputs or target launch.
class GroupEngine {
public:
    using Emit=BringupEngine::Emit;
    GroupEngine(std::string nonce,Emit emit):nonce_(std::move(nonce)),emit_(std::move(emit)),backend_(std::make_shared<LocalBackend>()),budget_(std::make_shared<NoticeBudget>()){}
    ~GroupEngine(){for(auto& target:targets_)target.engine.reset();backend_->close();}
    bool closed()const{return finished_;}
    void prepare(const Json& body) {
        if(!targets_.empty() || body.size()!=3 || body.at("phase")!="prepare" || body.at("profile")!="tz-core-1")throw std::runtime_error("PROTOCOL_ERROR");
        const auto list=body.contains("targets")?body.at("targets"):Json::array({body.at("target")});
        if(!list.is_array() || list.empty() || list.size()>16)throw std::runtime_error("PROTOCOL_ERROR");
        std::set<std::string> ids;
        for(const auto& t:list) {
            const auto id=t.at("processId").get<std::string>();
            if(!ids.insert(id).second)throw std::runtime_error("PROTOCOL_ERROR");
            targets_.push_back({id,std::make_unique<BringupEngine>(nonce_,[this,id](const char* opcode,Json notice){
                if(std::string_view(opcode)=="sessionStopped") {
                    cleanup_[id]=notice.at("cleanupStatus")=="complete";return;
                }
                emit_(opcode,std::move(notice));
            },backend_,budget_),t,false});
#ifdef ANALYZER_N7_TEST_ONLY_CHILD_DENIAL
            if(targets_.size()==2)targets_.back().engine->denyAttachForTest();
#endif
        }
        advancePreparation();
    }
    void acknowledged(const std::string& opcode,const Json& body,const std::string& processId) {
        if(opcode!="attachAttemptStarted" && opcode!="ready" && opcode!="bindingRegistered" && opcode!="eventBatch")return;
        auto& target=find(processId);
        if((opcode=="attachAttemptStarted" || opcode=="ready") && body.contains("skipReason")) {
            const auto reason=body.at("skipReason").get<std::string>();
            if(reason!="PROCESS_EXITED" && reason!="CHILD_DISAPPEARED" && reason!="IDENTITY_UNVERIFIED" &&
               reason!="TARGET_IDENTITY_MISMATCH" && reason!="ARCHITECTURE_UNSUPPORTED" && reason!="TRACE_CANCELLED" &&
               reason!="TRACE_TIMEOUT" && reason!="BACKEND_UNAVAILABLE" && reason!="BACKEND_POLICY_REJECTED")throw std::runtime_error("PROTOCOL_ERROR");
            if(opcode=="ready")target.skipReady();else target.skipAttempt();return;
        }
        if(target.closed())return; // Valid late ACK cannot revive a closed session/listener.
        target.acknowledged(opcode,body);
    }
    void record(const Json& body) {
        if(recorded_ || stopping_ || targets_.empty() || body.size()!=1 || body.at("phase")!="record")throw std::runtime_error("PROTOCOL_ERROR");
        bool ready=false;
        for(const auto& t:targets_) {
            if(t.engine->prepared())ready=true;
            else if(!t.engine->closed())throw std::runtime_error("PROTOCOL_ERROR");
        }
        if(!ready)throw std::runtime_error("PROTOCOL_ERROR");
        recorded_=true;
        for(auto& t:targets_)if(t.engine->prepared())t.engine->record(body);
    }
    void heartbeat(){for(auto& t:targets_)if(!t.engine->closed())t.engine->heartbeat();}
    void advancePreparation() {
        for(auto& t:targets_)t.engine->advancePreparation();
        if(stopping_)return;
        // Reserve a slot through identity/ready ACK, not just the native call.
        // Emit attempts only as slots become available, in the frozen prefix.
        // The retained-lease ACK is therefore adjacent to native task launch.
        auto active=std::count_if(targets_.begin(),targets_.end(),[](const auto& t){return t.started && !t.engine->prepared() && !t.engine->closed();});
        for(auto& t:targets_) {
            if(!t.started && active<4) {
                t.started=true;++active;
                t.engine->prepare({{"phase","prepare"},{"profile","tz-core-1"},{"target",t.identity}});
            }
            if(t.engine->needsPreparation())t.engine->startPreparation();
        }
    }
    void preparationFailed(const std::string& code,const std::string& detail) {
        for(auto& t:targets_)if(!t.engine->closed())emit_("error",{{"code",code},{"stage","prepare"},{"processId",t.id},{"message",detail}});
        stop();
    }
    void stop(){if(stopping_ || finished_)return;stopping_=true;for(auto& t:targets_)t.engine->stop();
        if(targets_.empty()){finished_=true;emit_("sessionStopped",{{"cleanupStatus",backend_->close()?"complete":"unconfirmed"},{"reasonCode","TRACE_CANCELLED"}});}}
    void poll() {
        if(finished_)return;
        // The caller only polls with an empty outgoing wire queue. Drain one target
        // per turn so 16x19 coverage facts never burst through the frozen 256 cap.
        for(std::size_t count=0;count<targets_.size();++count) {
            const auto i=cursor_++%targets_.size();
            if(!targets_[i].engine->closed()){targets_[i].engine->poll();break;}
        }
        if(!targets_.empty() && std::all_of(targets_.begin(),targets_.end(),[](const auto& t){return t.engine->closed();})) {
            bool complete=backend_->close();
            for(const auto& t:targets_)complete=cleanup_.contains(t.id) && cleanup_.at(t.id) && complete;
            finished_=true;
            emit_("sessionStopped",{{"cleanupStatus",complete?"complete":"unconfirmed"},{"reasonCode",recorded_?"TRACE_CANCELLED":"BACKEND_UNAVAILABLE"}});
        }
    }
private:
    struct Target {std::string id;std::unique_ptr<BringupEngine> engine;Json identity;bool started;};
    BringupEngine& find(const std::string& id) {
        const auto t=std::find_if(targets_.begin(),targets_.end(),[&](const auto& t){return t.id==id;});
        if(t==targets_.end())throw std::runtime_error("PROTOCOL_ERROR");return *t->engine;
    }
    std::string nonce_;Emit emit_;std::shared_ptr<LocalBackend> backend_;
    std::shared_ptr<NoticeBudget> budget_;
    std::vector<Target> targets_;std::map<std::string,bool> cleanup_;
    bool stopping_=false,recorded_=false,finished_=false;
    std::size_t cursor_=0;
};
}
