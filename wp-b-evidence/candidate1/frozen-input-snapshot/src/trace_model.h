#pragma once
#include "trace_backend.h"
#include "trace_output_admission.h"
#include <map>

namespace analyzer::trace {
enum class Lifecycle { idle, preparing, attaching, recording, stopping, closed };
enum class TargetStatus { recorded, failed, partial };
enum class SessionStatus { complete, partial, failed };
struct TargetResult { TargetIdentity identity; TargetStatus status; std::vector<FailureCode> reasonCodes; };
struct ExcludedTarget { TargetIdentity identity; FailureCode reasonCode; };
struct BindingState {
    BindingRegistration registration;
    std::vector<CoverageWindow> windows;
    BindingStatus status = BindingStatus::unavailable;
    bool recording = false, terminal = false;
};
// Pure host-side normalized consumer. It never opens a process or invokes a backend.
// accept() success is the authorization to ACK that notice; transport ACKs remain private.
class SessionModel {
public:
    SessionModel(SessionRequest, std::vector<TargetIdentity> frozenCandidates, BackendDescriptor);
    std::optional<TraceFailure> accept(const BackendNotice&, const std::string& receivedAt);
    std::optional<TraceFailure> startRecording(const std::vector<std::string>& startAckProcessIds);
    void requestStop(StopReason);
    void finish(CleanupStatus);
    Lifecycle lifecycle() const { return lifecycle_; }
    SessionStatus status() const;
    std::vector<TargetResult> targets() const;
    std::vector<ExcludedTarget> excluded() const;
    const std::map<std::string, BindingState>& bindings() const { return bindings_; }
    const std::vector<TraceEvent>& events() const { return events_; }
    bool hasEvent(const std::string& id) const { return eventIndex_.contains(id); }
    std::size_t normalizedBufferBytes() const;
    const std::vector<TraceFailure>& diagnostics() const { return diagnostics_; }
    const std::vector<Loss>& losses() const { return losses_; }
    // Fixed revision4 producer only; no CLI option and no default-path policy.
    void outputAdmission(std::shared_ptr<OutputAdmission>);
    bool outputAdmissionEnabled()const noexcept{return bool(outputAdmission_);}
    SelectionProjection selectionProjection(const BackendNotice* candidate=nullptr) const;
private:
    struct TargetState {
        TargetIdentity identity;
        bool attempted = false, ready = false, acknowledged = false, recorded = false, stopped = false;
        std::vector<FailureCode> reasons;
    };
    SessionRequest request_;
    BackendDescriptor descriptor_;
    Lifecycle lifecycle_ = Lifecycle::preparing;
    std::map<std::string, TargetState> targets_;
    std::vector<std::string> order_;
    std::map<std::string, BindingState> bindings_;
    std::vector<TraceEvent> events_;
    std::map<std::string, std::size_t> eventIndex_;
    std::map<std::string, std::uint64_t> lastSequence_;
    std::vector<TraceFailure> diagnostics_;
    std::vector<Loss> losses_;
    std::size_t rawBytes_ = 2; // Compact JSON array delimiters; UTF8 bytes, not characters.
    bool incomplete_ = false;
    std::shared_ptr<OutputAdmission> outputAdmission_;
    std::optional<TraceFailure> outputBudget(std::string,std::optional<std::string>,const EventEntry* =nullptr,const char* message="Revision4 derived-output admission ceiling reached");
    std::optional<TraceFailure> registerBinding(const BindingRegistration&,std::map<std::string,BindingState>* preparation=nullptr);
    std::optional<TraceFailure> reject(std::string, std::optional<std::string> process = {},
        std::optional<std::string> binding = {});
    void mark(std::string, FailureCode);
};
}
