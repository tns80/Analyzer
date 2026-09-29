#pragma once
// Private fixed-profile N3B engine. Never crosses ITraceBackend's value boundary.
#include "trace_agent_embedded.h"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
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
            if (state_ != State::readyAck || !body.contains("bindingId") || !body.at("bindingId").is_string())
                throw std::runtime_error("PROTOCOL_ERROR");
            bindingId_ = body.at("bindingId").get<std::string>();
            if (bindingId_.size() != 67 || bindingId_.substr(0, 3) != "tb:")
                throw std::runtime_error("PROTOCOL_ERROR");
            state_ = State::prepared;
        }
    }
    void record(const Json& body) {
        if (state_ != State::prepared || body.size() != 1 || body.at("phase") != "record")
            throw std::runtime_error("PROTOCOL_ERROR");
        state_ = State::starting;
        post("record");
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
        { std::lock_guard lock(mutex_); messages.swap(messages_); overflow = overflow_; }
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
                if (i.at("pid") != target_.at("pid") || i.at("creationTimeTicks") != target_.at("creationTimeTicks") ||
                    i.at("architecture") != target_.at("runtimeArchitecture") || i.at("nonce") != nonce_ ||
                    !samePath(i.at("path").get<std::string>(), target_.at("path").get<std::string>())) {
                    fail("TARGET_IDENTITY_MISMATCH", "identity", "agent self identity differs from Observer lease"); break;
                }
                state_ = State::resolving;
                post("resolve");
            } else if (kind == "binding" && state_ == State::resolving) {
                auto binding = p.at("binding");
                if (binding.at("api") != "GetLocalTime" || binding.at("generation") != 0)
                    throw std::runtime_error("PROTOCOL_ERROR");
                binding["processId"] = target_.at("processId");
                binding["processEvidenceId"] = target_.at("processEvidenceId");
                state_ = State::readyAck;
                emit_("ready", {{"processId", target_.at("processId")}, {"identityVerified", true}, {"binding", binding}});
            } else if (kind == "recording" && state_ == State::starting) {
                activeFrom_ = p.at("observedAt").get<std::string>();
                state_ = State::recording;
                emit_("coverage", coverage(p, false));
            } else if (kind == "entry" && (state_ == State::recording || state_ == State::stopping)) {
                auto event = p;
                event.erase("kind");
                event["bindingId"] = bindingId_;
                emit_("eventBatch", {{"processId", target_.at("processId")}, {"events", Json::array({event})}});
            } else if (kind == "closed" && (state_ == State::recording || state_ == State::stopping)) {
                emit_("coverage", coverage(p, true));
                emit_("loss", {{"processId", target_.at("processId")}, {"droppedKnown", p.at("droppedKnown")},
                    {"lossUnknown", false}, {"internalSuppressed", p.at("internalSuppressed")}});
                if (p.at("reason") != "requested") failed_ = true;
                cleanup(true);
            } else throw std::runtime_error("PROTOCOL_ERROR");
        }
    }
private:
    enum class State { idle, attemptAck, handshake, resolving, readyAck, prepared, starting, recording, stopping, closed };
    State state_ = State::idle;
    std::string nonce_, bindingId_, activeFrom_;
    Emit emit_;
    Json target_;
    FridaDeviceManager* manager_ = nullptr;
    FridaDevice* device_ = nullptr;
    FridaSession* session_ = nullptr;
    FridaScript* script_ = nullptr;
    gulong signal_ = 0;
    bool initialized_ = false, failed_ = false, overflow_ = false;
    std::mutex mutex_;
    std::deque<Json> messages_;
    static std::wstring wide(const std::string& s) {
        const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (!n) throw std::runtime_error("PROTOCOL_ERROR");
        std::wstring out(n, L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), n);
        return out;
    }
    static bool samePath(const std::string& a, const std::string& b) {
        const auto x = wide(a), y = wide(b);
        return CompareStringOrdinal(x.c_str(), static_cast<int>(x.size()), y.c_str(), static_cast<int>(y.size()), TRUE) == CSTR_EQUAL;
    }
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
            if (self.messages_.size() >= 64) self.overflow_ = true;
            else self.messages_.push_back(std::move(value));
        } catch (...) { std::lock_guard lock(self.mutex_); self.overflow_ = true; }
    }
    void post(const char* type) {
        const auto text = Json({{"type", type}}).dump();
        frida_script_post(script_, text.c_str(), nullptr);
    }
    Json coverage(const Json& p, bool closed) const {
        return {{"processId", target_.at("processId")}, {"bindingId", bindingId_}, {"generation", 0},
            {"activeFrom", activeFrom_}, {"activeUntil", closed ? p.at("observedAt") : Json(nullptr)},
            {"sequenceFirst", closed && p.at("lastSequence") != "0" ? Json("1") : Json(nullptr)},
            {"sequenceLast", closed && p.at("lastSequence") != "0" ? p.at("lastSequence") : Json(nullptr)},
            {"complete", closed}, {"status", "active_window"}};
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
        const auto source = "const config = " + Json({{"nonce", nonce_}}).dump() + ";\n" + fixedAgentSource;
        auto* options = frida_script_options_new();
        frida_script_options_set_runtime(options, FRIDA_SCRIPT_RUNTIME_QJS);
        frida_script_options_set_name(options, "analyzer-n3b-getlocaltime");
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
