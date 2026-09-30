#pragma once
// Private fixed-profile N3B engine. Never crosses ITraceBackend's value boundary.
#include "trace_agent_embedded.h"
#include "trace_identity_handshake.h"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <map>
#include <thread>

namespace analyzer::worker {
using Json = nlohmann::json;
class BringupEngine {
public:
    using Emit = std::function<void(const char*, Json)>;
    BringupEngine(std::string nonce, Emit emit) : nonce_(std::move(nonce)), emit_(std::move(emit)) {}
    ~BringupEngine() { cleanup(false); }
    bool closed() const { return state_ == State::closed; }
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
        if (opcode == "attachAttemptStarted") {
            if (state_ != State::attemptAck) throw std::runtime_error("PROTOCOL_ERROR");
            attach(); // Parent rechecks the retained Observer lease BEFORE this ACK.
        } else if (opcode == "ready") {
            if (state_ != State::readyAck || !body.contains("bindings") || body.at("bindings").size()!=bindings_.size())
                throw std::runtime_error("PROTOCOL_ERROR");
            for(const auto& accepted:body.at("bindings")) acceptBinding(accepted);
            state_ = State::prepared;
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
    void heartbeat() { if (script_ && state_ != State::closed) post("lease"); }
    void stop() {
        if (closed()) return;
        if (state_ == State::recording) { state_ = State::stopping; post("stop"); }
        else cleanup(true);
    }
    void poll() {
        std::deque<Json> messages;
        bool overflow;
        { std::lock_guard lock(mutex_); messages.swap(messages_); queuedBytes_=0;overflow = overflow_; }
        if (overflow) { fail("TRACE_BUDGET_EXCEEDED", "collect", "bounded agent notice queue overflow"); return; }
        for (const auto& message : messages) {
            if (closed()) break;
            if (message.value("type", "") != "send" || !message.contains("payload")) {
                fail("SCRIPT_ERROR", "hook", message.dump()); break;
            }
            const auto& p = message.at("payload");
            const auto kind = p.at("kind").get<std::string>();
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
            } else if (kind == "entry" && (state_ == State::recording || state_ == State::stopping)) {
                auto event = p;
                event.erase("kind");
                bool registered=false;
                for(const auto& [token,binding]:bindings_)if(binding.contains("bindingId") && binding.at("bindingId")==event.at("bindingId"))registered=true;
                if(!registered)throw std::runtime_error("PROTOCOL_ERROR");
                emit_("eventBatch", {{"processId", target_.at("processId")}, {"events", Json::array({event})}});
            } else if (kind == "closed" && (state_ == State::recording || state_ == State::stopping)) {
                for(const auto& window:p.at("windows"))emit_("coverage",coverage(window));
                emit_("loss", {{"processId", target_.at("processId")}, {"droppedKnown", p.at("droppedKnown")},
                    {"lossUnknown", false}, {"internalSuppressed", p.at("internalSuppressed")}});
                if (p.at("reason") != "requested") failed_ = true;
                cleanup(true);
            } else if(kind=="bindingExpired") {
                fail("HOOK_INSTALL_FAILED","hook","module unloaded before registration ACK");
            } else if(kind=="moduleFailure") {
                fail("HOOK_INSTALL_FAILED","hook",p.at("detail").get<std::string>());
            } else throw std::runtime_error("PROTOCOL_ERROR");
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
    FridaDeviceManager* manager_ = nullptr;
    FridaDevice* device_ = nullptr;
    FridaSession* session_ = nullptr;
    FridaScript* script_ = nullptr;
    gulong signal_ = 0;
    bool initialized_ = false, failed_ = false, overflow_ = false;
    std::mutex mutex_;
    std::deque<Json> messages_;
    std::size_t queuedBytes_=0;
    // Cancellation bounds each blocking C API operation. The parent additionally
    // has a wall-clock watchdog and owns the worker Job, never the target process.
    template<class F> static auto bounded(unsigned ms, F operation) {
        auto* cancel = g_cancellable_new();
        std::mutex mutex;
        std::condition_variable condition;
        bool done = false;
        std::thread timer([&] {
            std::unique_lock lock(mutex);
            if (!condition.wait_for(lock, std::chrono::milliseconds(ms), [&] { return done; }))
                g_cancellable_cancel(cancel);
        });
        const auto finish = [&] {
            { std::lock_guard lock(mutex); done = true; }
            condition.notify_one(); timer.join(); g_object_unref(cancel);
        };
        try { auto result = operation(cancel); finish(); return result; }
        catch (...) { finish(); throw; }
    }
    static void message(FridaScript*, const gchar* text, GBytes*, gpointer data) noexcept {
        auto& self = *static_cast<BringupEngine*>(data);
        try {
            if (strlen(text) > 1024 * 1024) throw std::runtime_error("oversized agent notice");
            auto value = Json::parse(text);
            std::lock_guard lock(self.mutex_);
            const auto bytes=strlen(text);
            if (self.messages_.size() >= 256 || bytes>512*1024-self.queuedBytes_) self.overflow_ = true;
            else {self.queuedBytes_+=bytes;self.messages_.push_back(std::move(value));}
        } catch (...) { std::lock_guard lock(self.mutex_); self.overflow_ = true; }
    }
    void post(const char* type,Json body=Json::object()) {
        body["type"]=type;const auto text = body.dump();
        frida_script_post(script_, text.c_str(), nullptr);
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
    Json coverage(const Json& p) const {
        const auto& binding=bindings_.at(p.at("token").get<std::string>());
        if(!binding.contains("bindingId") || binding.at("bindingId")!=p.at("bindingId") || binding.at("generation")!=p.at("generation"))throw std::runtime_error("PROTOCOL_ERROR");
        auto result=p;result.erase("token");result["processId"]=target_.at("processId");return result;
    }
    void fail(const char* code, const char* stage, const std::string& detail) {
        failed_ = true;
        emit_("error", {{"code", code}, {"stage", stage}, {"processId", target_.value("processId", "")}, {"message", detail}});
        cleanup(true);
    }
    void attach() {
        frida_init(); initialized_ = true;
        manager_ = frida_device_manager_new();
        GError* error = nullptr;
        device_ = frida_device_manager_get_device_by_type_sync(manager_, FRIDA_DEVICE_TYPE_LOCAL, 0, nullptr, &error);
        if (!device_) { const std::string detail = error ? error->message : "no local device";
            g_clear_error(&error); fail("BACKEND_UNAVAILABLE", "prepare", detail); return; }
        const auto pid = target_.at("pid").get<guint>();
        session_ = bounded(2000, [&](GCancellable* cancel) { return frida_device_attach_sync(device_, pid, nullptr, cancel, &error); });
        if (!session_) {
            const char* code = "BACKEND_UNAVAILABLE";
            if (error && error->domain == FRIDA_ERROR) {
                if (error->code == FRIDA_ERROR_PERMISSION_DENIED) code = "ATTACH_DENIED";
                else if (error->code == FRIDA_ERROR_PROCESS_NOT_FOUND) code = "PROCESS_EXITED";
                else if (error->code == FRIDA_ERROR_TIMED_OUT) code = "TRACE_TIMEOUT";
            }
            if (error && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) code = "TRACE_TIMEOUT";
            const std::string detail = error ? error->message : "attach failed";
            g_clear_error(&error); fail(code, "attach", detail); return;
        }
        Json config{{"nonce",nonce_}};
#ifdef ANALYZER_TRACE_MINIMAL_SMOKE
        config["minimalSmoke"]=true; // Compile-time internal smoke subset only.
#endif
        const auto source = "const config = " + config.dump() + ";\n" + fixedAgentSource;
        auto* options = frida_script_options_new();
        frida_script_options_set_runtime(options, FRIDA_SCRIPT_RUNTIME_QJS);
        frida_script_options_set_name(options, "analyzer-tz-core-1");
        script_ = bounded(2000, [&](GCancellable* cancel) { return frida_session_create_script_sync(session_, source.c_str(), options, cancel, &error); });
        g_object_unref(options);
        if (!script_) { const std::string detail = error ? error->message : "script creation failed";
            g_clear_error(&error); fail("SCRIPT_ERROR", "prepare", detail); return; }
        signal_ = g_signal_connect(script_, "message", G_CALLBACK(message), this);
        state_ = State::handshake;
        bounded(2000, [&](GCancellable* cancel) { frida_script_load_sync(script_, cancel, &error); return 0; });
        if (error) { const std::string detail = error->message; g_clear_error(&error); fail("SCRIPT_ERROR", "prepare", detail); }
    }
    void cleanup(bool notify) noexcept {
        if (closed()) return;
        bool complete = true;
        try {
            GError* error = nullptr;
            if (script_) {
                if (signal_) g_signal_handler_disconnect(script_, signal_);
                bounded(1000, [&](GCancellable* cancel) { frida_script_unload_sync(script_, cancel, &error); return 0; });
                if (error) { complete = false; g_clear_error(&error); }
                g_object_unref(script_); script_ = nullptr;
            }
            if (session_) {
                bounded(1000, [&](GCancellable* cancel) { frida_session_detach_sync(session_, cancel, &error); return 0; });
                if (error) { complete = false; g_clear_error(&error); }
                g_object_unref(session_); session_ = nullptr;
            }
            if (device_) { g_object_unref(device_); device_ = nullptr; }
            if (manager_) {
                bounded(500, [&](GCancellable* cancel) { frida_device_manager_close_sync(manager_, cancel, &error); return 0; });
                if (error) { complete = false; g_clear_error(&error); }
                g_object_unref(manager_); manager_ = nullptr;
            }
            if (initialized_) { frida_deinit(); initialized_ = false; }
            state_ = State::closed;
            if (notify) emit_("sessionStopped", {{"cleanupStatus", complete ? "complete" : "unconfirmed"},
                {"reasonCode", failed_ ? "BACKEND_UNAVAILABLE" : "TRACE_CANCELLED"}});
        } catch (...) { state_ = State::closed; }
    }
};
}
