#pragma once
// Private N9 resource policy. Borrowed validated proposals, never a second
// registry/event store or a backend/wire interface. Default model has no policy.
#include "trace_backend.h"
#include <memory>
#include <span>
namespace analyzer::trace {
class SessionModel;
struct TargetResult;
struct ExcludedTarget;
enum class SessionStatus;
struct SelectionProjection {
    std::vector<TargetResult> targets;
    std::vector<ExcludedTarget> excluded;
    SessionStatus status;
};
class OutputAdmission {
public:
    virtual ~OutputAdmission()=default;
    virtual bool binding(const SessionModel&,const BindingRegistration&)=0;
    virtual bool ready(const SessionModel&,std::span<const BindingRegistration>)=0;
    virtual bool coverage(const SessionModel&,const Coverage&)=0;
    virtual bool event(const SessionModel&,const TraceEvent&)=0;
    virtual bool notice(const SessionModel&,const BackendNotice&)=0;
    virtual void committed(const SessionModel&) noexcept=0;
    virtual void discard() noexcept=0;
    virtual void reset(const SessionModel&)=0;
    virtual void changed(const SessionModel&) noexcept=0;
    virtual std::size_t residentBytes()const noexcept=0;
    virtual std::size_t pendingResidentBytes()const noexcept=0;
    virtual std::optional<std::uint64_t> refusedEvent(const EventEntry&)=0;
};
}
