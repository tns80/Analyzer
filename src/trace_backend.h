#pragma once

// Analyzer-owned normalized boundary. No platform/backend handles or JSON objects.
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace analyzer::trace {
inline constexpr const char* specVersion = "V03-S1.2";
enum class Architecture { x86, x64, unsupported };
enum class Stage { prepare, attach, identity, hook, collect, transport, stop, export_report };
enum class FailureCode {
    not_observed, identity_unverified, target_identity_mismatch, architecture_unsupported,
    attach_denied, backend_unavailable, backend_policy_rejected, process_exited,
    child_disappeared, api_unavailable, hook_install_failed, script_error,
    protocol_error, ipc_error, trace_timeout, trace_budget_exceeded,
    trace_cancelled, cleanup_unconfirmed, process_budget
};
std::string codeName(FailureCode);
struct TraceFailure {
    FailureCode code = FailureCode::protocol_error;
    Stage stage = Stage::prepare;
    std::optional<std::string> processId, bindingId;
    std::optional<std::uint32_t> nativeError;
    std::string message;
    bool operator==(const TraceFailure&) const = default;
};
template<class T> using Outcome = std::variant<T, TraceFailure>;
struct BackendDescriptor {
    std::string name, version, buildId, policyId, hostArchitecture;
    std::vector<Architecture> hostArchitectures, targetArchitectures;
    std::vector<std::string> features;
    std::string agentBuildHash;
};
struct TargetIdentity {
    std::string processId;
    std::uint32_t pid = 0;
    std::string creationTimeTicks, path;
    Architecture runtimeArchitecture = Architecture::unsupported;
    std::string processEvidenceId;
    bool operator==(const TargetIdentity&) const = default;
};
enum class Scope { root, existing_tree };
struct Limits {
    std::uint32_t durationMs = 5000, maxEvents = 20000, maxProcesses = 16;
    std::uint32_t maxRawBytes = 16 * 1024 * 1024, maxTraceBytes = 48 * 1024 * 1024;
    std::uint32_t prepareTimeoutMs = 10000, cleanupTimeoutMs = 3000;
};
struct SessionRequest {
    std::string sessionId, nonce, rootProcessId;
    Scope scope = Scope::root;
    std::vector<TargetIdentity> targets; // Frozen attempt queue, root first; not final report targets.
    std::string profile = "tz-core-1";
    Limits limits;
};
struct SessionHandle {
    std::uint64_t value = 0;
    bool operator==(const SessionHandle&) const = default;
};
enum class Resolution { export_address, forwarder_resolved, resolved_address_chain_unknown, unresolved };
struct Forwarder {
    std::string module, symbol, forwarderTarget;
    bool operator==(const Forwarder&) const = default;
};
struct BindingRegistration {
    std::string bindingId, processId, processEvidenceId;
    std::optional<std::string> api;
    std::vector<std::string> apiCandidates;
    std::optional<std::string> apiModule, exportModule, exportModulePath;
    std::optional<std::string> implementationModule, implementationModulePath, address;
    std::uint64_t generation = 0;
    Resolution resolution = Resolution::unresolved;
    std::vector<Forwarder> forwarderChain;
    bool operator==(const BindingRegistration&) const = default;
};
enum class BindingStatus { active_window, partial, unavailable, failed };
struct CoverageWindow {
    std::string activeFrom;
    std::optional<std::string> activeUntil, sequenceFirst, sequenceLast;
    bool complete = false;
    bool operator==(const CoverageWindow&) const = default;
};
enum class CallerStatus { matched, unknown, failed };
enum class TimezoneContext { system_default_requested, explicit_argument, not_applicable, unknown };
struct Provenance {
    std::string backendDescriptorId, agentBuildHash, traceSpecVersion = specVersion;
    std::string processEvidenceId, bindingId;
    bool operator==(const Provenance&) const = default;
};
// All fields here are immutable semantic input. Host receivedAt is deliberately separate.
struct EventEntry {
    std::string eventId, sessionId, observedAt, sequence;
    std::uint32_t pid = 0, tid = 0;
    std::string processId, creationTimeTicks, processPath, processEvidenceId;
    Architecture runtimeArchitecture = Architecture::unsupported;
    std::string bindingId;
    std::optional<std::string> api;
    std::vector<std::string> apiCandidates;
    std::optional<std::string> apiModule, implementationModule, implementationModulePath;
    std::optional<std::string> callerAddress, callerModule, callerModulePath, callerRva;
    std::optional<std::uint64_t> callerGeneration;
    CallerStatus callerStatus = CallerStatus::unknown;
    std::optional<std::string> callerReason;
    TimezoneContext timezoneContext = TimezoneContext::unknown;
    Provenance provenance;
    // api_call_entry, source=trace, method=function_entry_interception, count=1,
    // registry=null and reliability are fixed by this type; no arbitrary payload.
    bool operator==(const EventEntry&) const = default;
};
struct TraceEvent { EventEntry entry; std::string receivedAt; };
struct AttachAttemptStarted { std::string processId; };
struct Ready { std::string processId; bool identityVerified = false; std::vector<BindingRegistration> bindings; };
struct BindingRegistered { std::string processId; BindingRegistration binding; };
struct Coverage {
    std::string processId, bindingId;
    std::uint64_t generation = 0;
    // No window exists when a registered binding is unavailable or hook install
    // failed. The public ApiBinding then has windows=[], never invented times.
    std::optional<CoverageWindow> window;
    BindingStatus status = BindingStatus::partial;
    std::vector<FailureCode> reasonCodes;
};
struct EventBatch { std::string processId; std::uint64_t batchSequence = 0; std::vector<EventEntry> events; };
struct Loss {
    std::string processId;
    std::optional<std::uint64_t> droppedKnown;
    bool lossUnknown = false;
    std::uint64_t internalSuppressed = 0;
    std::vector<FailureCode> reasonCodes;
};
struct ProcessStopped { std::string processId; FailureCode reasonCode; };
enum class CleanupStatus { not_run, complete, unconfirmed };
struct SessionStopped { CleanupStatus cleanupStatus; std::string reasonCode; };
using BackendNotice = std::variant<AttachAttemptStarted, Ready, BindingRegistered, Coverage,
    EventBatch, Loss, ProcessStopped, TraceFailure, SessionStopped>;
enum class StopReason { duration_elapsed, cancelled, budget, parent_exit, backend_error };
struct CleanupResult {
    CleanupStatus status = CleanupStatus::not_run;
    std::vector<std::string> affectedProcessIds;
    std::vector<TraceFailure> diagnostics;
};
class ITraceBackend {
public:
    virtual ~ITraceBackend() = default;
    virtual BackendDescriptor describe() const = 0;
    virtual Outcome<SessionHandle> start(const SessionRequest&) = 0;
    virtual std::vector<BackendNotice> poll(SessionHandle, std::uint32_t maxItems, std::uint32_t timeoutMs) = 0;
    virtual void requestStop(SessionHandle, StopReason) = 0;
    virtual CleanupResult close(SessionHandle, std::uint32_t deadlineMs) = 0;
};
std::optional<TraceFailure> validateRequest(const SessionRequest&);
std::string bindingId(const std::string& sessionId, const BindingRegistration&);
std::string descriptorId(const BackendDescriptor&);
}
