#pragma once
#include <chrono>
#include <optional>
#include <string>
namespace analyzer::trace::workerclient {
using DeadlineClock=std::chrono::steady_clock;
// Existing policies, extracted without changing behaviour for offline proof.
inline bool durationElapsed(bool enabled,DeadlineClock::time_point now,DeadlineClock::time_point epoch,unsigned ms) {
    return enabled && now-epoch>=std::chrono::milliseconds(ms);
}
inline auto responseDeadline(DeadlineClock::time_point now,unsigned ms){return now+std::chrono::milliseconds(ms);}
// Host-owned barrier epoch and immutable first-stop cleanup deadline.
struct TraceHostDeadlines {
    // Transport poll cadence only, never a cleanup guarantee reserve (R2-A2).
    static constexpr unsigned cleanupPollQuantumMs=5;
    std::optional<DeadlineClock::time_point> barrier,stop,cleanupDeadline;
    void barrierEstablished(DeadlineClock::time_point at){if(!barrier)barrier=at;}
    void stopRequested(DeadlineClock::time_point at){if(!stop){stop=at;cleanupDeadline=at+std::chrono::milliseconds(3000);}}
    bool durationDue(DeadlineClock::time_point now,unsigned ms)const{return barrier && durationElapsed(true,now,*barrier,ms);}
    bool cleanupDue(DeadlineClock::time_point now)const{return stop && durationElapsed(true,now,*stop,3000);}
    bool cleanupWorkDue(DeadlineClock::time_point now)const{return cleanupDue(now);}
    auto capCleanupWork(DeadlineClock::time_point response)const{return capReceive(response);}
    DeadlineClock::time_point capReceive(DeadlineClock::time_point response)const{return cleanupDeadline && *cleanupDeadline<response?*cleanupDeadline:response;}
};
// Internal backend timing only; never part of the public JSON schema.
enum class CleanupPhase {normal_work,expiry_observed,containment,outcome_returned};
struct CleanupTiming {
    CleanupPhase phase=CleanupPhase::normal_work;
    std::optional<DeadlineClock::time_point> firstExpiryObserved,containmentIssued,containmentCompleted,outcomeReady,resultReturned;
    bool jobCloseSucceeded=false,confirmed=false;
    unsigned long jobCloseError=0;
};
inline const char* driverFailureCode(const std::string& error) {
    if(error=="worker response timeout")return "TRACE_TIMEOUT";
    if(error.starts_with("CLEANUP_UNCONFIRMED:") || error=="worker cleanup exit timeout" || error=="cleanup unconfirmed")return "CLEANUP_UNCONFIRMED";
    if(error.starts_with("IPC read closed:") || error=="IPC write" || error=="IPC read")return "IPC_ERROR";
    if(error.starts_with("PROTOCOL_ERROR"))return "PROTOCOL_ERROR";
    if(error.starts_with("TRACE_BUDGET_EXCEEDED"))return "TRACE_BUDGET_EXCEEDED";
    if(error.starts_with("BACKEND_POLICY_REJECTED"))return "BACKEND_POLICY_REJECTED";
    return "BACKEND_UNAVAILABLE"; // Unknown driver error retains its exact text.
}
}
