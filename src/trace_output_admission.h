#pragma once
// Private N9 resource policy. Borrowed validated proposals, never a second
// registry/event store or a backend/wire interface. Default model has no policy.
#include "trace_backend.h"
#include <memory>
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
    virtual bool coverage(const SessionModel&,const Coverage&)=0;
    virtual bool event(const SessionModel&,const TraceEvent&)=0;
    virtual bool notice(const SessionModel&,const BackendNotice&)=0;
    virtual void committed(const SessionModel&)=0;
    virtual void reset(const SessionModel&)=0;
    virtual void changed(const SessionModel&)=0;
    virtual std::optional<std::uint64_t> refusedEvent(const EventEntry&)=0;
};
}
