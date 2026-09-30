#pragma once
#include <chrono>
#include <optional>
namespace analyzer::trace::workerclient {
using DeadlineClock=std::chrono::steady_clock;
// Existing policies, extracted without changing behaviour for offline proof.
inline bool durationElapsed(bool enabled,DeadlineClock::time_point now,DeadlineClock::time_point epoch,unsigned ms) {
    return enabled && now-epoch>=std::chrono::milliseconds(ms);
}
inline auto responseDeadline(DeadlineClock::time_point now,unsigned ms){return now+std::chrono::milliseconds(ms);}
#ifdef ANALYZER_TESTING
// TEST_ONLY candidate for the two confirmed host timing defects. Not wired into
// product scheduling; cannot be represented as a proved TR028 backend repair.
struct BarrierCleanupDeadlineCandidate {
    std::optional<DeadlineClock::time_point> barrier,stop;
    void barrierEstablished(DeadlineClock::time_point at){if(!barrier)barrier=at;}
    void stopRequested(DeadlineClock::time_point at){if(!stop)stop=at;}
    bool durationDue(DeadlineClock::time_point now,unsigned ms)const{return barrier && durationElapsed(true,now,*barrier,ms);}
    bool cleanupDue(DeadlineClock::time_point now)const{return stop && durationElapsed(true,now,*stop,3000);}
};
#endif
}
