// Private x64 worker bootstrap. Real target preparation/attach is N3B work.
// N3A builds and audits this entry plus the source-built Frida asset closure.
// No target PID, user script, endpoint or backend path is accepted here.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <frida-core.h>
#include <nlohmann/json.hpp>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include "trace_wire.h"

namespace {
using Json = nlohmann::json;
constexpr std::uint32_t maxFrame = 1024 * 1024;

bool transfer(HANDLE handle, void* buffer, DWORD size, bool write) {
    auto* bytes = static_cast<unsigned char*>(buffer);
    while (size != 0) {
        DWORD done = 0;
        const BOOL ok = write ? WriteFile(handle, bytes, size, &done, nullptr)
                              : ReadFile(handle, bytes, size, &done, nullptr);
        if (!ok || done == 0) return false;
        bytes += done;
        size -= done;
    }
    return true;
}

Json readFrame(HANDLE input) {
    std::array<unsigned char, 4> prefix{};
    if (!transfer(input, prefix.data(), 4, false)) throw std::runtime_error("IPC_ERROR");
    const std::uint32_t size = std::uint32_t(prefix[0]) | (std::uint32_t(prefix[1]) << 8) |
        (std::uint32_t(prefix[2]) << 16) | (std::uint32_t(prefix[3]) << 24);
    if (size == 0 || size > maxFrame) throw std::runtime_error("PROTOCOL_ERROR");
    std::string bytes(size, '\0');
    if (!transfer(input, bytes.data(), size, false)) throw std::runtime_error("IPC_ERROR");
    return analyzer::trace::wire::decode(bytes);
}

bool writeFrame(HANDLE output, const Json& value) {
    auto bytes = value.dump();
    if (bytes.size() > maxFrame) return false;
    const auto size = static_cast<std::uint32_t>(bytes.size());
    std::array<unsigned char, 4> prefix{static_cast<unsigned char>(size),
        static_cast<unsigned char>(size >> 8), static_cast<unsigned char>(size >> 16),
        static_cast<unsigned char>(size >> 24)};
    return transfer(output, prefix.data(), 4, true) && transfer(output, bytes.data(), size, true);
}

HANDLE parseHandle(std::string_view text) {
    std::uintptr_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value == 0 ||
        value == std::numeric_limits<std::uintptr_t>::max()) throw std::runtime_error("bad handle");
    const auto handle = reinterpret_cast<HANDLE>(value);
    if (GetFileType(handle) != FILE_TYPE_PIPE) throw std::runtime_error("not a pipe");
    return handle;
}

bool hexNonce(std::string_view value) {
    return value.size() == 32 && value.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
}

#ifdef ANALYZER_N3B_BRINGUP
#include "trace_worker_group.h"
#include "trace_worker_schedule.h"
#include "trace_internal_progress_file.h"

// At most two individually ACKed frames, as specified by the private protocol.
// Agent callbacks enqueue; they never wait for a pipe write or a host ACK.
// Compile-time unit instantiation only; production always uses GroupEngine.
// The no-target workload exercises this exact pump, not copied wire logic.
template<class Engine = analyzer::worker::GroupEngine>
int bringup(HANDLE input, HANDLE output, const std::string& session, const std::string& nonce) {
    using Clock = std::chrono::steady_clock;
    std::uint64_t incoming = 0, outgoing = 0;
    struct Pending {std::uint64_t sequence;std::string opcode,processId;std::size_t bytes;std::optional<int> terminal;};
    std::deque<Pending> pending;
    std::deque<std::pair<std::string, Json>> queue;
    std::size_t queueBytes=0;
    bool described = false;
    auto lastHost = Clock::now(), lastLease = Clock::now(), started = Clock::now();
    bool recording = false, stopping = false, failed = false;
    bool preparationAccepted = false;
    Engine engine(nonce, [&](const char* opcode, Json body) {
        const auto bytes=body.dump().size();
        if (queue.size()+pending.size() >= 256 || bytes>512*1024-queueBytes) throw std::runtime_error("TRACE_BUDGET_EXCEEDED");
        if (std::string_view(opcode) == "coverage" && body.at("activeUntil").is_null()) recording = true;
        queue.emplace_back(opcode, std::move(body));
        queueBytes+=bytes;
    });
    for (;;) {
      try {
        const auto now = Clock::now();
        if (now - lastHost > std::chrono::seconds(3)) throw std::runtime_error("IPC_ERROR");
        if (!recording && !stopping && now - started > std::chrono::seconds(10))
            throw std::runtime_error("TRACE_TIMEOUT");
        if (stopping && now - started > std::chrono::seconds(3))
            throw std::runtime_error("CLEANUP_UNCONFIRMED");
        bool progressed=false;
        for(unsigned readCount=0;readCount<4;++readCount) {
            DWORD available = 0;
            if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr)) throw std::runtime_error("IPC_ERROR");
            if (!available)break;
            progressed=true;
            const Json frame = readFrame(input);
            BOOL inJob = FALSE;
            if (!IsProcessInJob(GetCurrentProcess(), nullptr, &inJob) || !inJob) return 2;
            analyzer::trace::wire::envelope(frame,session,nonce,incoming);
            ++incoming;
            lastHost = Clock::now();
            const auto opcode = frame.at("opcode").get<std::string>();
            const auto& body = frame.at("body");
            N7_PROGRESS("worker",opcode.c_str(),"frame_received");
            if (opcode == "ack") {
                if(pending.empty())throw std::runtime_error("PROTOCOL_ERROR");
                const auto current=pending.front();const auto& pendingOpcode=current.opcode;
                if (!body.at("sequence").is_number_unsigned() || body.at("sequence") != current.sequence ||
                    body.size() != (pendingOpcode == "ready" ? (body.contains("skipReason")?3u:2u) : pendingOpcode=="bindingRegistered"?3u:pendingOpcode=="eventBatch"?2u:pendingOpcode=="attachAttemptStarted"&&body.contains("skipReason")?2u:1u)) throw std::runtime_error("PROTOCOL_ERROR");
                if(pendingOpcode=="eventBatch" && (!body.at("accepted").is_array() || body.at("accepted").size()>256))throw std::runtime_error("PROTOCOL_ERROR");
                pending.pop_front();queueBytes-=current.bytes;
                engine.acknowledged(pendingOpcode, body,current.processId);
                if(current.terminal)return *current.terminal; // Every preceding frame was ACKed in order.
            } else if (opcode == "describe") {
                if (described || !body.empty()) throw std::runtime_error("PROTOCOL_ERROR");
                described = true;
                queue.emplace_back("describe", Json{{"backend", "frida"}, {"version", frida_version_string()},
                    {"policyId", "analyzer-observe-only-1"}, {"hostArchitecture", "x64"},
                    {"stage", "N7"}, {"attachAvailable", true}, {"agentSourceHash", fixedAgentHash}, {"agentVariant", fixedAgentVariant}});
                queueBytes+=queue.back().second.dump().size();
            } else if (opcode == "start") {
                if (!described) throw std::runtime_error("PROTOCOL_ERROR");
                if (body.at("phase") == "lease") {
                    if (body.size() != 1) throw std::runtime_error("PROTOCOL_ERROR");
                } else {
                    if (body.at("phase") == "prepare") {
                        if (!pending.empty() || !queue.empty()) throw std::runtime_error("PROTOCOL_ERROR");
                        engine.prepare(body);
                        preparationAccepted=true;
                    }
                    else {engine.record(body);recording=true;}
                }
            } else if (opcode == "stop") {
                if (!body.empty() || stopping) throw std::runtime_error("PROTOCOL_ERROR");
                stopping = true; started = Clock::now(); engine.stop();
            } else throw std::runtime_error("PROTOCOL_ERROR");
        }
        // Owned native tasks continue regardless of wire ACKs. Poll one bounded
        // callback, without waiting for the entire outgoing transport to drain.
        engine.advancePreparation();
        if(analyzer::worker::mayProgressNotices(queue.size()+pending.size(),queueBytes))engine.poll();
        if (!engine.closed() && Clock::now() - lastLease >= std::chrono::milliseconds(500)) {
            engine.heartbeat(); lastLease = Clock::now();
        }
        while (pending.size()<2 && !queue.empty()) {
            auto notice = std::move(queue.front()); queue.pop_front();
            if (!writeFrame(output, {{"protocolVersion", 1}, {"sessionId", session}, {"nonce", nonce},
                {"batchSequence", ++outgoing}, {"opcode", notice.first}, {"body", notice.second}}))
                throw std::runtime_error("IPC_ERROR");
            std::optional<int> terminal;
            if(notice.first=="sessionStopped")terminal=failed?4:notice.second.at("cleanupStatus")=="complete"?0:3;
#ifdef ANALYZER_N8_RAW_PIPE_PROOF
            // Compile-time no-target proof only: terminal raw fact follows real
            // owned native close/deinit. No normalized sessionStopped input.
            if(notice.first=="unitNativeClosed")terminal=0;
#endif
            pending.push_back({outgoing,notice.first,notice.second.value("processId",""),notice.second.dump().size(),terminal});
            progressed=true;
        }
#ifdef ANALYZER_N8_RAW_PIPE_PROOF
        if constexpr(requires{engine.pumpProgress(pending.size(),queue.size(),queueBytes);})
            engine.pumpProgress(pending.size(),queue.size(),queueBytes);
#endif
        if(!progressed)Sleep(5);
      } catch(const std::exception& error) {
        const std::string cause=dynamic_cast<const Json::exception*>(&error)?"PROTOCOL_ERROR: invalid command/notice fields":error.what();
        if(!preparationAccepted || failed || recording || stopping)throw std::runtime_error(cause);
        failed=true;stopping=true;started=Clock::now();
        const auto code=cause.starts_with("PROTOCOL_ERROR")?std::string("PROTOCOL_ERROR"):
            cause=="TRACE_TIMEOUT" || cause=="IPC_ERROR" || cause=="TRACE_BUDGET_EXCEEDED"?cause:"BACKEND_UNAVAILABLE";
        engine.preparationFailed(code,"worker preparation exception: "+cause);
      }
    }
}
#endif

int main(int argc, char** argv) {
    // Exactly the two inherited anonymous-pipe handles and session identity.
    // There is no standalone target/agent/remote-device command-line mode.
    if (argc != 5) return 2;
    try {
        const HANDLE input = parseHandle(argv[1]), output = parseHandle(argv[2]);
        const std::string session = argv[3], nonce = argv[4];
        if (input == output || session.empty() || session.size() > 128 || !hexNonce(nonce)) return 2;
#ifdef ANALYZER_N7_INTERNAL_PROGRESS
        BOOL ownJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),nullptr,&ownJob) || !ownJob)return 2;
        analyzer::worker::InternalProgressFile progressFile(nonce);
#endif
#ifdef ANALYZER_N3B_BRINGUP
        return bringup<>(input, output, session, nonce);
#else
        // The host must create the worker within its own kill-on-close Job.
        // This necessary check cannot by itself prove correct parent Job ownership.
        std::uint64_t incoming = 0, outgoing = 0, unacked = 0;
        bool described = false;
        auto send = [&](const char* opcode, Json body) {
            if (unacked != 0) throw std::runtime_error("PROTOCOL_ERROR");
            ++outgoing;
            if (!writeFrame(output, {{"protocolVersion", 1}, {"sessionId", session}, {"nonce", nonce},
                {"batchSequence", outgoing}, {"opcode", opcode}, {"body", std::move(body)}}))
                throw std::runtime_error("IPC_ERROR");
            unacked = outgoing;
        };
        for (;;) {
            const Json frame = readFrame(input);
            BOOL inJob = FALSE;
            if (!IsProcessInJob(GetCurrentProcess(), nullptr, &inJob) || !inJob) return 2;
            if (!frame.is_object() || frame.size() != 6 || !frame.at("protocolVersion").is_number_unsigned() ||
                frame.at("protocolVersion") != 1 || frame.at("sessionId") != session || frame.at("nonce") != nonce ||
                !frame.at("batchSequence").is_number_unsigned() ||
                incoming == std::numeric_limits<std::uint64_t>::max() ||
                frame.at("batchSequence").get<std::uint64_t>() != incoming + 1 || !frame.at("body").is_object())
                throw std::runtime_error("PROTOCOL_ERROR");
            ++incoming;
            const std::string opcode = frame.at("opcode").get<std::string>();
            const auto& body = frame.at("body");
            if (opcode == "ack") {
                if (body.size() != 1 || !body.at("sequence").is_number_unsigned() || unacked == 0 ||
                    body.at("sequence").get<std::uint64_t>() != unacked)
                    throw std::runtime_error("PROTOCOL_ERROR");
                unacked = 0;
            } else if (opcode == "describe") {
                if (described || !body.empty()) throw std::runtime_error("PROTOCOL_ERROR");
                described = true;
                send("describe", {{"backend", "frida"}, {"version", frida_version_string()},
                    {"policyId", "analyzer-observe-only-1"}, {"hostArchitecture", "x64"},
                    {"stage", "N3A"}, {"attachAvailable", false}});
            } else if (opcode == "stop") {
                if (!body.empty()) throw std::runtime_error("PROTOCOL_ERROR");
                send("sessionStopped", {{"cleanupStatus", "complete"}, {"reasonCode", "TRACE_CANCELLED"}});
                return 0; // No target/backend session has been created by this bootstrap.
            } else if (opcode == "start") {
                if (!described) throw std::runtime_error("PROTOCOL_ERROR");
                send("error", {{"code", "BACKEND_UNAVAILABLE"}, {"stage", "prepare"},
                    {"message", "N3A worker has no target session engine; N3B gate required"}});
                return 3;
            } else {
                throw std::runtime_error("PROTOCOL_ERROR");
            }
        }
#endif
    } catch (const std::exception& error) {
        // A full queue may itself prevent an error frame from being enqueued.
        // The held worker exit is a separate truthful private failure signal.
        if(std::string_view(error.what()).starts_with("TRACE_BUDGET_EXCEEDED"))return 5;
        if(std::string_view(error.what()).starts_with("PROTOCOL_ERROR") || dynamic_cast<const Json::exception*>(&error))return 6;
        return 4;
    } catch (...) {
        // Invalid/untrusted transport never enters Frida. The parent classifies
        // its protocol/IPC failure using the frame it sent and pipe outcome.
        return 4;
    }
}
