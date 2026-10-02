#pragma once
// Private fixed-profile N3B engine. Never crosses ITraceBackend's value boundary.
#include "trace_agent_embedded.h"
#include "trace_identity_handshake.h"
#include "trace_worker_schedule.h"
#include "trace_internal_progress.h"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <map>
#include <thread>
#include <memory>
#include <atomic>
#include <cstdio>

namespace analyzer::worker {
using Json = nlohmann::json;
inline const char* preparationFailureCode(const GError* error,const char* fallback,bool stopped=false) {
    if(error && g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED))return stopped?"TRACE_CANCELLED":"TRACE_TIMEOUT";
    if(error && g_error_matches(error,FRIDA_ERROR,FRIDA_ERROR_TIMED_OUT))return "TRACE_TIMEOUT";
    return fallback;
}
inline void freezePreparationCancellation(std::atomic<unsigned>& cause,unsigned requested) {
    unsigned none=0;cause.compare_exchange_strong(none,requested);
}
template<class F> auto boundedCallWithCancel(unsigned ms,GCancellable* cancel,F operation N7_PROGRESS_PARAMETERS,std::function<void()> deadlineFired={}) {
    N7_PROGRESS(subject,stage,"start");
    std::mutex mutex;std::condition_variable condition;bool done=false;
    std::thread timer([&]{std::unique_lock lock(mutex);if(!condition.wait_for(lock,std::chrono::milliseconds(ms),[&]{return done;})){if(deadlineFired)deadlineFired();N7_PROGRESS(subject,stage,"cancel_begin");g_cancellable_cancel(cancel);N7_PROGRESS(subject,stage,"cancel_done");}});
    const auto finish=[&]{{std::lock_guard lock(mutex);done=true;}condition.notify_one();timer.join();};
    try{auto result=operation(cancel);N7_PROGRESS(subject,stage,"operation_returned");finish();N7_PROGRESS(subject,stage,"done");return result;}catch(...){N7_PROGRESS(subject,stage,"exception");finish();throw;}
}
template<class F> auto boundedCall(unsigned ms,F operation N7_PROGRESS_PARAMETERS) {
    auto* cancel=g_cancellable_new();
    try{auto value=boundedCallWithCancel(ms,cancel,std::move(operation) N7_PROGRESS_CONTEXT(subject,stage));g_object_unref(cancel);return value;}
    catch(...){g_object_unref(cancel);throw;}
}
// One local device/runtime per private worker; the existing target engine owns its
// own session/script. Lazy open keeps initialization after the verified attempt ACK.
class LocalBackend {
public:
    ~LocalBackend(){close();}
    bool open(std::string& detail) {
        if(device_)return true;
        if(closed_){detail="backend already closed";return false;}
        if(attempted_){detail=error_;return false;}
        attempted_=true;
        N7_PROGRESS("shared","backend_open","start");
        frida_init();initialized_=true;manager_=frida_device_manager_new();
        GError* error=nullptr;
        device_=frida_device_manager_get_device_by_type_sync(manager_,FRIDA_DEVICE_TYPE_LOCAL,0,nullptr,&error);
        if(!device_){detail=error?error->message:"no local device";error_=detail;g_clear_error(&error);return false;}
        N7_PROGRESS("shared","backend_open","done");return true;
    }
    FridaDevice* device()const{return device_;}
    bool close() noexcept {
        if(closed_)return complete_;
        GError* error=nullptr;
        if(device_){g_object_unref(device_);device_=nullptr;}
        if(manager_){N7_PROGRESS("shared","manager_close","start");try{boundedCall(500,[&](GCancellable* cancel){frida_device_manager_close_sync(manager_,cancel,&error);return 0;} N7_PROGRESS_CONTEXT("shared","manager_close"));}catch(...){complete_=false;}N7_PROGRESS("shared","manager_close",error?"error":"returned");if(error){complete_=false;g_clear_error(&error);}g_object_unref(manager_);manager_=nullptr;}
        if(initialized_){N7_PROGRESS("shared","deinit","start");frida_deinit();N7_PROGRESS("shared","deinit","done");initialized_=false;}
        closed_=true;return complete_;
    }
private:
    FridaDeviceManager* manager_=nullptr;FridaDevice* device_=nullptr;
    bool initialized_=false,closed_=false,complete_=true,attempted_=false;std::string error_;
};
class NoticeBudget {
public:
    bool reserve(std::size_t bytes) {std::lock_guard lock(mutex_);if(count_>=256 || bytes>512*1024-bytes_)return false;++count_;bytes_+=bytes;return true;}
    void release(std::size_t count,std::size_t bytes) {std::lock_guard lock(mutex_);count_-=count;bytes_-=bytes;}
private:
    std::mutex mutex_;std::size_t count_=0,bytes_=0;
};
class BringupEngine {
public:
    using Emit = std::function<void(const char*, Json)>;
    BringupEngine(std::string nonce, Emit emit,std::shared_ptr<LocalBackend> backend={},std::shared_ptr<NoticeBudget> budget={})
        : nonce_(std::move(nonce)), emit_(std::move(emit)),backend_(backend?std::move(backend):std::make_shared<LocalBackend>()),
          budget_(budget?std::move(budget):std::make_shared<NoticeBudget>()) {}
    ~BringupEngine() {
        cancelPreparation();task_.join();cleanupResources();
        // Signal handlers are disconnected before releasing callback storage.
        // The shared budget must not retain reservations owned by this engine.
        {std::lock_guard lock(mutex_);budget_->release(messages_.size(),queuedBytes_);messages_.clear();queuedBytes_=0;}
        if(preparationCancel_)g_object_unref(preparationCancel_);
    }
    bool closed() const { return !task_.active() && state_ == State::closed; }
    bool prepared() const { return !task_.active() && state_ == State::prepared; }
    bool needsPreparation()const{return !task_.active() && authorized_ && state_==State::attemptAck;}
    bool preparing()const{return task_.active() && taskKind_==TaskKind::prepare;}
    void startPreparation() {
        if(!needsPreparation())throw std::runtime_error("PROTOCOL_ERROR");
        std::string detail;if(!backend_->open(detail)){fail("BACKEND_UNAVAILABLE","prepare",detail);return;}
        preparationCancel_=g_cancellable_new();taskKind_=TaskKind::prepare;
        task_.launch([this]{boundedCallWithCancel(2000,preparationCancel_,[this](GCancellable*){attach();return 0;} N7_PROGRESS_CONTEXT(target_.at("processId"),"native_attempt"),[this]{freezePreparationCancellation(preparationCancellationCause_,1);});});
    }
    void advancePreparation() {
        if(!task_.active() || !task_.done())return;
        const auto kind=taskKind_;
        try{task_.finish();}catch(const std::exception& e){pendingFailure_=Json{{"code","BACKEND_UNAVAILABLE"},{"stage","prepare"},{"message",e.what()}};}
        catch(...){pendingFailure_=Json{{"code","BACKEND_UNAVAILABLE"},{"stage","prepare"},{"message","unknown preparation exception"}};}
        taskKind_=TaskKind::none;
        if(preparationCancel_){g_object_unref(preparationCancel_);preparationCancel_=nullptr;}
        if(kind==TaskKind::cleanup) {
            state_=State::closed;
            if(cleanupNotify_ && !cleanupComplete_)emit_("error",{{"code","CLEANUP_UNCONFIRMED"},{"stage","stop"},{"processId",target_.value("processId","")},{"message","cleanup stopped/unconfirmed at "+cleanupStage_+": "+cleanupDetail_}});
            if(cleanupNotify_)emit_("sessionStopped",{{"cleanupStatus",cleanupComplete_?"complete":"unconfirmed"},{"reasonCode",failed_?"BACKEND_UNAVAILABLE":"TRACE_CANCELLED"}});
        } else if(!pendingFailure_.is_null()) {
            const auto failure=pendingFailure_;pendingFailure_=nullptr;
            fail(failure.at("code").get<std::string>().c_str(),failure.at("stage").get<std::string>().c_str(),failure.at("message"));
        } else if(stopRequested_)cleanup(true);
    }
    void cancelPreparation()noexcept{if(preparationCancel_){freezePreparationCancellation(preparationCancellationCause_,2);N7_PROGRESS(target_.value("processId",""),"explicit_cancel","start");g_cancellable_cancel(preparationCancel_);N7_PROGRESS(target_.value("processId",""),"explicit_cancel","done");}}
#ifdef ANALYZER_N7_TEST_ONLY_CHILD_DENIAL
    void denyAttachForTest(){denyAttach_=true;}
#endif
    void skipAttempt() {if(closed())return;if(state_!=State::attemptAck)throw std::runtime_error("PROTOCOL_ERROR");failed_=true;cleanup(true);}
    void skipReady() {if(closed())return;if(state_!=State::readyAck)throw std::runtime_error("PROTOCOL_ERROR");failed_=true;cleanup(true);}
    void prepare(const Json& body) {
        if (state_ != State::idle || body.size() != 3 || body.at("phase") != "prepare" ||
            body.at("profile") != "tz-core-1") throw std::runtime_error("PROTOCOL_ERROR");
        const auto& t = body.at("target");
        if (!t.is_object() || t.size() != 6 || !t.at("pid").is_number_unsigned() ||
            t.at("pid").get<std::uint64_t>() == 0 || t.at("pid").get<std::uint64_t>() > MAXDWORD ||
            (t.at("runtimeArchitecture") != "x64" && t.at("runtimeArchitecture") != "x86"))
            throw std::runtime_error("PROTOCOL_ERROR");
        for (const auto* field : {"processId", "creationTimeTicks", "path", "processEvidenceId"})
            if (!t.at(field).is_string() || t.at(field).get<std::string>().empty())
                throw std::runtime_error("PROTOCOL_ERROR");
        target_ = t;
        state_ = State::attemptAck;
        emit_("attachAttemptStarted", {{"processId", t.at("processId")}});
    }
    void acknowledged(const std::string& opcode, const Json& body) {
        // A valid in-flight control ACK may arrive after cancellation/detach.
        // It cannot authorize/post through a script owned by cleanup. Event
        // credit remains separate so a stopping live agent can finish draining.
        if(opcode!="eventBatch" && (stopRequested_ || taskKind_==TaskKind::cleanup || state_==State::closed))return;
        if(opcode=="eventBatch") {
            if(eventCredits_.empty())return; // Legacy fixed single-entry notice has no credit.
            const auto credit=eventCredits_.front();
            if(!body.at("accepted").is_array() || body.at("accepted").size()>256)throw std::runtime_error("PROTOCOL_ERROR");
            std::size_t next=0;
            for(const auto& admitted:body.at("accepted")) {
                const auto& allowed=credit.at("records");
                while(next<allowed.size() && allowed.at(next)!=admitted)++next;
                if(next==allowed.size())throw std::runtime_error("PROTOCOL_ERROR");++next;
                for(auto& [token,w]:windows_)if(w.at("bindingId")==admitted.at("bindingId")) {
                    if(w.at("sequenceFirst").is_null())w["sequenceFirst"]=admitted.at("sequence");
                    w["sequenceLast"]=admitted.at("sequence");
                }
            }
            eventCredits_.pop_front();
            // An unexpected detach can start native cleanup while a valid event
            // ACK is in flight. Never read/post through a concurrently released
            // script; joining the owned task publishes its cleanup state.
            if(!task_.active() && !closed() && script_)post("eventsAccepted",{{"lastSequence",credit.at("lastSequence")},{"accepted",body.at("accepted")}});
        } else if (opcode == "attachAttemptStarted") {
            if (state_ != State::attemptAck) throw std::runtime_error("PROTOCOL_ERROR");
            authorized_=true; // Parent rechecks the retained lease BEFORE ACK; bounded pump launches later.
        } else if (opcode == "ready") {
            if (state_ != State::readyAck || !body.contains("bindings") || body.at("bindings").size()!=bindings_.size())
                throw std::runtime_error("PROTOCOL_ERROR");
            for(const auto& accepted:body.at("bindings")) acceptBinding(accepted);
            state_ = State::prepared;
            N7_PROGRESS(target_.at("processId"),"ready_ack","accepted");
        } else if(opcode=="bindingRegistered") {
            if(state_!=State::recording)throw std::runtime_error("PROTOCOL_ERROR");
            acceptBinding(body);post("bindingAccepted",{{"token",body.at("token")},{"bindingId",body.at("bindingId")}});
        }
    }
    void record(const Json& body) {
        if (state_ != State::prepared || body.size() != 1 || body.at("phase") != "record")
            throw std::runtime_error("PROTOCOL_ERROR");
        state_ = State::starting;
        Json accepted=Json::array();
        for(const auto& [token,binding]:bindings_)accepted.push_back({{"token",token},{"bindingId",binding.at("bindingId")}});
        post("record",{{"bindings",accepted}});
    }
    void heartbeat() { if (!task_.active() && script_ && state_ != State::closed && !detachedReason_.load()) post("lease"); }
    void stop() {
        stopRequested_=true;
        if(task_.active()){cancelPreparation();return;}
        if (closed()) return;
        if (state_ == State::recording) { state_ = State::stopping; post("stop"); }
        else cleanup(true);
    }
    void poll() {
        if(task_.active())return;
        std::deque<Json> messages;
        bool overflow;
        { std::lock_guard lock(mutex_);
          if(!messages_.empty()) {
              auto item=std::move(messages_.front());messages_.pop_front();
              queuedBytes_-=item.second;budget_->release(1,item.second);
              messages.push_back(std::move(item.first));
          }
          overflow = overflow_; }
        if (overflow) { fail("TRACE_BUDGET_EXCEEDED", "collect", "bounded agent notice queue overflow"); return; }
        for (const auto& message : messages) {
            if (closed()) break;
            if (message.value("type", "") != "send" || !message.contains("payload")) {
                // QJS error descriptions/stacks are not product trace payloads.
                fail("SCRIPT_ERROR", "hook", "fixed agent reported a script error"); break;
            }
            const auto& p = message.at("payload");
            const auto kind = p.at("kind").get<std::string>();
            N7_PROGRESS(target_.at("processId"),kind=="recording"?"agent_recording":kind=="identity"?"agent_identity":kind=="bindings"?"agent_bindings":kind=="closed"?"agent_closed":"agent_notice","worker_poll_received");
            if (kind == "identity" && state_ == State::handshake) {
                const auto& i = p.at("identity");
                const analyzer::trace::TargetIdentity expected{target_.at("processId").get<std::string>(),target_.at("pid").get<std::uint32_t>(),
                    target_.at("creationTimeTicks").get<std::string>(),target_.at("path").get<std::string>(),
                    target_.at("runtimeArchitecture")=="x64"?analyzer::trace::Architecture::x64:analyzer::trace::Architecture::x86,
                    target_.at("processEvidenceId").get<std::string>()};
                const analyzer::trace::AgentSelfIdentity self{i.at("pid").get<std::uint32_t>(),i.at("creationTimeTicks").get<std::string>(),
                    i.at("path").get<std::string>(),i.at("architecture").get<std::string>(),i.at("nonce").get<std::string>()};
                if (!analyzer::trace::matchesAgentIdentity(expected,nonce_,self)) {
                    fail("TARGET_IDENTITY_MISMATCH", "identity", "agent self identity differs from Observer lease"); break;
                }
                state_ = State::resolving;
                post("resolve");
            } else if(kind=="bootstrapFacts" && state_==State::resolving) {
                bootstrapFacts_=p;bootstrapFacts_.erase("kind");
            } else if (kind == "bindings" && state_ == State::resolving) {
                Json initial=Json::array();
                for(const auto& item:p.at("bindings"))initial.push_back(registerBinding(item));
                for(const auto& item:initial)if(item.at("binding").at("apiModule")=="kernel32.dll" && item.at("binding").at("resolution")=="unresolved") {
                    fail("API_UNAVAILABLE","hook","mandatory Win32 export unavailable");return;
                }
                state_ = State::readyAck;
                emit_("ready", {{"processId", target_.at("processId")}, {"identityVerified", true}, {"bindings", initial},{"bootstrapFacts",bootstrapFacts_}});
            } else if(kind=="bindingRegistered" && state_==State::recording) {
                auto item=registerBinding(p);
                emit_("bindingRegistered",{{"processId",target_.at("processId")},{"token",item.at("token")},{"binding",item.at("binding")}});
            } else if (kind == "recording" && state_ == State::starting) {
                state_ = State::recording;
                for(const auto& window:p.at("windows"))emit_("coverage",coverage(window));
            } else if(kind=="coverage" && (state_==State::recording || state_==State::stopping)) {
                emit_("coverage",coverage(p.at("window")));
            } else if(kind=="entries" && (state_==State::recording || state_==State::stopping)) {
                Json entries=Json::array();
                if(!p.at("entries").is_array() || p.at("entries").empty() || p.at("entries").size()>256 || eventCredits_.size()>=2)throw std::runtime_error("PROTOCOL_ERROR");
                for(auto event:p.at("entries")) {
                    if(event.at("kind")!="entry")throw std::runtime_error("PROTOCOL_ERROR");event.erase("kind");
                    bool registered=false;for(const auto& [token,b]:bindings_)if(b.contains("bindingId") && b.at("bindingId")==event.at("bindingId"))registered=true;
                    if(!registered)throw std::runtime_error("PROTOCOL_ERROR");
                    entries.push_back(std::move(event));
                }
                if(entries.back().at("sequence")!=p.at("lastSequence"))throw std::runtime_error("PROTOCOL_ERROR");
                Json records=Json::array();for(const auto& e:entries)records.push_back({{"bindingId",e.at("bindingId")},{"sequence",e.at("sequence")}});
                eventCredits_.push_back({{"lastSequence",p.at("lastSequence")},{"records",records}});
                emit_("eventBatch",{{"processId",target_.at("processId")},{"events",entries}});
            } else if (kind == "entry" && (state_ == State::recording || state_ == State::stopping)) {
                auto event = p;
                event.erase("kind");
                bool registered=false;
                for(const auto& [token,binding]:bindings_)if(binding.contains("bindingId") && binding.at("bindingId")==event.at("bindingId"))registered=true;
                if(!registered)throw std::runtime_error("PROTOCOL_ERROR");
                for(auto& [token,window]:windows_)if(window.at("bindingId")==event.at("bindingId")) {
                    if(window.at("sequenceFirst").is_null())window["sequenceFirst"]=event.at("sequence");
                    window["sequenceLast"]=event.at("sequence");
                }
                emit_("eventBatch", {{"processId", target_.at("processId")}, {"events", Json::array({event})}});
            } else if (kind == "closed" && (state_ == State::recording || state_ == State::stopping)) {
                for(const auto& window:p.at("windows"))emit_("coverage",coverage(window));
                emit_("loss", {{"processId", target_.at("processId")}, {"droppedKnown", p.at("droppedKnown")},
                    {"lossUnknown", false}, {"internalSuppressed", p.at("internalSuppressed")},
                    {"reasonCodes",p.at("reason")=="TRACE_BUDGET_EXCEEDED"?Json::array({"TRACE_BUDGET_EXCEEDED"}):p.at("reason")=="lease_expired"?Json::array({"TRACE_CANCELLED"}):Json::array()}});
                if(p.at("reason")=="TRACE_BUDGET_EXCEEDED")emit_("error",{{"code","TRACE_BUDGET_EXCEEDED"},{"stage","collect"},{"processId",target_.at("processId")},{"message","fixed agent resource budget reached"}});
                if (p.at("reason") != "requested") failed_ = true;
                cleanup(true);
            } else if(kind=="hookFailure" && (state_==State::starting || state_==State::recording)) {
                bool registered=false;for(const auto& [token,b]:bindings_)if(b.contains("bindingId") && b.at("bindingId")==p.at("bindingId"))registered=true;
                if(!registered)throw std::runtime_error("PROTOCOL_ERROR");
                emit_("error",{{"code","HOOK_INSTALL_FAILED"},{"stage","hook"},{"processId",target_.at("processId")},
                    {"bindingId",p.at("bindingId")},{"message","fixed binding listener installation failed"}});
            } else if(kind=="budgetExceeded") {
                fail("TRACE_BUDGET_EXCEEDED","collect","fixed agent module-map budget reached");
            } else if(kind=="bindingExpired") {
                fail("HOOK_INSTALL_FAILED","hook","module unloaded before registration ACK");
            } else if(kind=="moduleFailure") {
                fail("HOOK_INSTALL_FAILED","hook",p.at("detail").get<std::string>());
            } else throw std::runtime_error("PROTOCOL_ERROR");
        }
        const auto detached=detachedReason_.load();
        if(!task_.active() && !closed() && detached) {
            if(detached==FRIDA_SESSION_DETACH_REASON_PROCESS_TERMINATED) {
                // Actual backend detach closes observed windows partially; no agent
                // notification is fabricated and no exited PID is reopened.
                const auto end=utcFileTime(detachedAt_.load());
                while(!windows_.empty()) {
                    auto window=windows_.begin()->second;
                    window["activeUntil"]=end;window["complete"]=false;window["status"]="partial";
                    window["reasonCodes"]=Json::array({"PROCESS_EXITED"});
                    emit_("coverage",coverage(window));
                }
                if(crashed_.load())emit_("error",{{"code","BACKEND_UNAVAILABLE"},{"stage","collect"},{"processId",target_.at("processId")},{"message","Target crash observed; stop further attach"}});
                emit_("processStopped",{{"processId",target_.at("processId")},{"reasonCode","PROCESS_EXITED"}});
                failed_=true;cleanup(true);
            } else fail(detached==FRIDA_SESSION_DETACH_REASON_PROCESS_REPLACED?"TARGET_IDENTITY_MISMATCH":"IPC_ERROR",
                        "transport","Frida session detached unexpectedly; no reattach");
        }
    }
private:
    enum class State { idle, attemptAck, handshake, resolving, readyAck, prepared, starting, recording, stopping, closed };
    State state_ = State::idle;
    std::string nonce_;
    std::map<std::string,Json> bindings_;
    Emit emit_;
    Json target_;
    Json bootstrapFacts_;
    std::shared_ptr<LocalBackend> backend_;
    std::shared_ptr<NoticeBudget> budget_;
    FridaSession* session_ = nullptr;
    FridaScript* script_ = nullptr;
    gulong signal_ = 0;
    gulong detachSignal_=0;
    std::atomic<int> detachedReason_=0;std::atomic<bool> crashed_=false;
    std::atomic<std::uint64_t> detachedAt_=0;
    std::map<std::string,Json> windows_;
    std::deque<Json> eventCredits_;
    bool failed_ = false, overflow_ = false;
    enum class TaskKind {none,prepare,cleanup};TaskKind taskKind_=TaskKind::none;
    OwnedPreparationTask task_;GCancellable* preparationCancel_=nullptr;
    bool authorized_=false,cleanupNotify_=false,cleanupComplete_=false;
    std::atomic<bool> stopRequested_=false;
    std::atomic<unsigned> preparationCancellationCause_=0; // 1 deadline, 2 stop; first cause is immutable.
    Json pendingFailure_=nullptr;
    std::string cleanupStage_="not_started",cleanupDetail_;
#ifdef ANALYZER_N7_TEST_ONLY_CHILD_DENIAL
    bool denyAttach_=false;
#endif
    std::mutex mutex_;
    std::deque<std::pair<Json,std::size_t>> messages_;
    std::size_t queuedBytes_=0;
    // Cancellation bounds each blocking C API operation. The parent additionally
    // has a wall-clock watchdog and owns the worker Job, never the target process.
    template<class F> static auto bounded(unsigned ms, F operation N7_PROGRESS_PARAMETERS) {
        return boundedCall(ms,std::move(operation) N7_PROGRESS_CONTEXT(subject,stage));
    }
    static void message(FridaScript*, const gchar* text, GBytes*, gpointer data) noexcept {
        auto& self = *static_cast<BringupEngine*>(data);
        try {
            if (strlen(text) > 1024 * 1024) throw std::runtime_error("oversized agent notice");
            auto value = Json::parse(text);
            N7_PROGRESS(self.target_.at("processId"),"agent_callback","received");
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
            if(value.value("type","")=="send" && value.contains("payload")) {
                N7_PROGRESS(self.target_.at("processId"),value.at("payload").value("kind","")=="recording"?"agent_recording":value.at("payload").value("kind","")=="identity"?"agent_identity":value.at("payload").value("kind","")=="bindings"?"agent_bindings":"agent_notice","callback_received");
            }
#endif
            std::lock_guard lock(self.mutex_);
            const auto bytes=strlen(text);
            if (!self.budget_->reserve(bytes)) self.overflow_ = true;
            else {
                try{self.messages_.emplace_back(std::move(value),bytes);self.queuedBytes_+=bytes;}
                catch(...){self.budget_->release(1,bytes);throw;}
            }
        } catch (...) { std::lock_guard lock(self.mutex_); self.overflow_ = true; }
    }
    void post(const char* type,Json body=Json::object()) {
        body["type"]=type;const auto text = body.dump();
        N7_PROGRESS(target_.at("processId"),type,"post_start");
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
        // Same IdleSource/context/priority/ref lifetime as pinned Script.post.
        // On-context API call is unchanged; this wrapper brackets actual dispatch.
        struct Dispatch {FridaScript* script;std::string text,id,type;};
        auto* dispatch=new Dispatch{static_cast<FridaScript*>(g_object_ref(script_)),text,target_.at("processId"),type};
        auto* source=g_idle_source_new();
        g_source_set_callback(source,[](gpointer data)->gboolean {
            auto& d=*static_cast<Dispatch*>(data);N7_PROGRESS(d.id,d.type.c_str(),"dispatch_start");
            frida_script_post(d.script,d.text.c_str(),nullptr);N7_PROGRESS(d.id,d.type.c_str(),"dispatch_return");return FALSE;
        },dispatch,[](gpointer data){auto* d=static_cast<Dispatch*>(data);g_object_unref(d->script);delete d;});
        g_source_attach(source,frida_get_main_context());g_source_unref(source);
#else
        frida_script_post(script_, text.c_str(), nullptr);
#endif
        N7_PROGRESS(target_.at("processId"),type,"post_returned_enqueue_only");
    }
    Json registerBinding(const Json& item) {
        const auto token=item.at("token").get<std::string>();auto binding=item.at("binding");
        if(bindings_.size()>=64 || bindings_.contains(token))throw std::runtime_error("PROTOCOL_ERROR");
        binding["processId"]=target_.at("processId");binding["processEvidenceId"]=target_.at("processEvidenceId");
        bindings_.emplace(token,binding);return {{"token",token},{"binding",binding}};
    }
    void acceptBinding(const Json& body) {
        const auto token=body.at("token").get<std::string>(),id=body.at("bindingId").get<std::string>();
        if(!bindings_.contains(token) || bindings_.at(token).contains("bindingId") || id.size()!=67 || id.substr(0,3)!="tb:")throw std::runtime_error("PROTOCOL_ERROR");
        bindings_.at(token)["bindingId"]=id;
    }
    Json coverage(const Json& p) {
        const auto& binding=bindings_.at(p.at("token").get<std::string>());
        if(!binding.contains("bindingId") || binding.at("bindingId")!=p.at("bindingId") || binding.at("generation")!=p.at("generation"))throw std::runtime_error("PROTOCOL_ERROR");
        auto result=p;result.erase("token");result["processId"]=target_.at("processId");
        if(p.at("activeUntil").is_null())windows_[p.at("token").get<std::string>()]=p;
        else windows_.erase(p.at("token").get<std::string>());
        return result;
    }
    static void detached(FridaSession*,FridaSessionDetachReason reason,FridaCrash* crash,gpointer data) noexcept {
        auto& self=*static_cast<BringupEngine*>(data);FILETIME at{};GetSystemTimeAsFileTime(&at);
        self.detachedAt_.store((std::uint64_t(at.dwHighDateTime)<<32)|at.dwLowDateTime);
        self.crashed_.store(crash!=nullptr);self.detachedReason_.store(reason);
    }
    static std::string utcFileTime(std::uint64_t ticks) {
        FILETIME at{static_cast<DWORD>(ticks),static_cast<DWORD>(ticks>>32)};SYSTEMTIME time{};
        if(!FileTimeToSystemTime(&at,&time))throw std::runtime_error("backend detach clock invalid");char text[32]{};
        std::snprintf(text,sizeof(text),"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",unsigned(time.wYear),unsigned(time.wMonth),unsigned(time.wDay),unsigned(time.wHour),unsigned(time.wMinute),unsigned(time.wSecond),unsigned(time.wMilliseconds));
        return text;
    }
    void fail(const char* code, const char* stage, const std::string& detail) {
        if(taskKind_==TaskKind::prepare){pendingFailure_={{"code",code},{"stage",stage},{"message",detail}};return;}
        failed_ = true;
        if(!windows_.empty())emit_("loss",{{"processId",target_.at("processId")},{"droppedKnown",nullptr},
            {"lossUnknown",true},{"internalSuppressed",0u},{"reasonCodes",Json::array({code})}});
        emit_("error", {{"code", code}, {"stage", stage}, {"processId", target_.value("processId", "")}, {"message", detail}});
        cleanup(true);
    }
    void attach() {
#ifdef ANALYZER_N7_TEST_ONLY_CHILD_DENIAL
        if(denyAttach_){fail("ATTACH_DENIED","attach","N7_TEST_ONLY_CHILD_DENIAL: compiled second-queue-target fault");return;}
#endif
        GError* error = nullptr;
        const auto pid = target_.at("pid").get<guint>();
        N7_PROGRESS(target_.at("processId"),"attach","start");
        session_ = frida_device_attach_sync(backend_->device(),pid,nullptr,preparationCancel_,&error);
        N7_PROGRESS(target_.at("processId"),"attach",error?"error":"returned");
        if (!session_) {
            const char* code = "BACKEND_UNAVAILABLE";
            if (error && error->domain == FRIDA_ERROR) {
                if (error->code == FRIDA_ERROR_PERMISSION_DENIED) code = "ATTACH_DENIED";
                else if (error->code == FRIDA_ERROR_PROCESS_NOT_FOUND) code = "PROCESS_EXITED";
                else if (error->code == FRIDA_ERROR_TIMED_OUT) code = "TRACE_TIMEOUT";
            }
            code=preparationFailureCode(error,code,preparationCancellationCause_.load()==2);
            const std::string detail = error ? error->message : "attach failed";
            g_clear_error(&error); fail(code, "attach", detail); return;
        }
        detachSignal_=g_signal_connect(session_,"detached",G_CALLBACK(detached),this);
        Json config{{"nonce",nonce_}};
#ifdef ANALYZER_TRACE_MINIMAL_SMOKE
        config["minimalSmoke"]=true; // Compile-time internal smoke subset only.
#endif
        const auto source = "const config = " + config.dump() + ";\n" + fixedAgentSource;
        auto* options = frida_script_options_new();
        frida_script_options_set_runtime(options, FRIDA_SCRIPT_RUNTIME_QJS);
        frida_script_options_set_name(options, "analyzer-tz-core-1");
        N7_PROGRESS(target_.at("processId"),"create_script","start");
        script_ = frida_session_create_script_sync(session_,source.c_str(),options,preparationCancel_,&error);
        N7_PROGRESS(target_.at("processId"),"create_script",error?"error":"returned");
        g_object_unref(options);
        if (!script_) { const std::string detail = error ? error->message : "script creation failed";
            const std::string code=preparationFailureCode(error,"SCRIPT_ERROR",preparationCancellationCause_.load()==2);
            g_clear_error(&error); fail(code.c_str(), "prepare", detail); return; }
        signal_ = g_signal_connect(script_, "message", G_CALLBACK(message), this);
        state_ = State::handshake;
        N7_PROGRESS(target_.at("processId"),"load_script","start");
        frida_script_load_sync(script_,preparationCancel_,&error);
        N7_PROGRESS(target_.at("processId"),"load_script",error?"error":"returned");
        if (error) { const std::string detail = error->message;const std::string code=preparationFailureCode(error,"SCRIPT_ERROR",preparationCancellationCause_.load()==2);
            g_clear_error(&error); fail(code.c_str(), "prepare", detail); }
    }
    void cleanup(bool notify) noexcept {
        if (closed() || task_.active()) return;
        cleanupNotify_=notify;taskKind_=TaskKind::cleanup;
        try{task_.launch([this]{cleanupComplete_=cleanupResources();});}
        catch(...){taskKind_=TaskKind::none;cleanupComplete_=false;state_=State::closed;}
    }
    bool cleanupResources() noexcept {
        if(state_==State::closed)return cleanupComplete_;
        bool complete = true;
        try {
            cleanupStage_="disconnect_handlers";
            GError* error = nullptr;
            const bool alreadyDetached=session_ && frida_session_is_detached(session_);
            N7_PROGRESS("cleanup","disconnect_handlers","start");
            if(session_ && detachSignal_){g_signal_handler_disconnect(session_,detachSignal_);detachSignal_=0;}
            if (script_) {
                if (signal_) g_signal_handler_disconnect(script_, signal_);
                cleanupStage_="script_unload";
                N7_PROGRESS(target_.at("processId"),"unload","start");
                if(!alreadyDetached)bounded(1000, [&](GCancellable* cancel) { frida_script_unload_sync(script_, cancel, &error); return 0; } N7_PROGRESS_CONTEXT(target_.at("processId"),"unload"));
                N7_PROGRESS(target_.at("processId"),"unload",alreadyDetached?"skipped_detached":error?"error":"returned");
                if (error) { complete = false;cleanupDetail_+="script_unload: "+std::string(error->message)+"; ";g_clear_error(&error); }
                g_object_unref(script_); script_ = nullptr;
            }
            if (session_) {
                cleanupStage_="session_detach";
                N7_PROGRESS(target_.at("processId"),"detach","start");
                if(!alreadyDetached)bounded(1000, [&](GCancellable* cancel) { frida_session_detach_sync(session_, cancel, &error); return 0; } N7_PROGRESS_CONTEXT(target_.at("processId"),"detach"));
                N7_PROGRESS(target_.at("processId"),"detach",alreadyDetached?"skipped_detached":error?"error":"returned");
                if (error) { complete = false;cleanupDetail_+="session_detach: "+std::string(error->message)+"; ";g_clear_error(&error); }
                g_object_unref(session_); session_ = nullptr;
            }
            cleanupStage_="backend_close";
            if(backend_.use_count()==1)complete=backend_->close()&&complete;
            cleanupStage_="release_callback_queue";
            {std::lock_guard lock(mutex_);budget_->release(messages_.size(),queuedBytes_);messages_.clear();queuedBytes_=0;}
            state_ = State::closed;
            cleanupStage_="resources_released";
            N7_PROGRESS("cleanup","resources_released",complete?"complete":"unconfirmed");
        } catch (const std::exception& error) { complete=false;cleanupDetail_=error.what();state_=State::closed; }
        catch (...) { complete=false;cleanupDetail_="unknown cleanup exception";state_=State::closed; }
        return complete;
    }
};
}
