#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_worker_schedule.h"
#include "trace_host_deadlines.h"
#include <future>
using namespace analyzer::worker;
TEST_CASE("N7 saved scheduling reproduces identity starvation without native attach") {
    // TEST_SEAM clock/work durations, not a claim about the historical exception.
    // All 16 notices were emitted by GroupEngine::prepare before the first ACK.
    unsigned queued=16,elapsedMs=0,polls=0,attempts=0;
    while(queued && elapsedMs<=10000) {
        --queued;++attempts; // send, ACK, synchronous operation
        elapsedMs+=800;
        if(mayPollNotices(0,queued))++polls;
    }
    CHECK(attempts==13);CHECK(elapsedMs>10000);CHECK(polls==0);
}
TEST_CASE("N7 wire predicate preserves backpressure including ACK and byte-independent count") {
    CHECK(mayPollNotices(0,0));CHECK_FALSE(mayPollNotices(1,0));
    CHECK_FALSE(mayPollNotices(0,1));CHECK_FALSE(mayPollNotices(0,256));
}
TEST_CASE("N7 owned preparation keeps the pump responsive and publishes only after completion") {
    std::promise<void> release;auto wait=release.get_future();int published=0;
    OwnedPreparationTask task;task.launch([&]{wait.wait();published=7;});
    CHECK(task.active());CHECK_FALSE(task.done());CHECK(mayPollNotices(0,0));
    CHECK_THROWS(task.launch([]{}));release.set_value();task.finish();
    CHECK(task.done());CHECK_FALSE(task.active());CHECK(published==7);
}
TEST_CASE("N7 preparation retains exception and joins before engine destruction") {
    OwnedPreparationTask task;task.launch([]{throw std::runtime_error("fixed operation failure");});
    CHECK_THROWS_WITH(task.finish(),"fixed operation failure");CHECK_FALSE(task.active());
    std::atomic<bool> cancelled=false,cleaned=false;
    {OwnedPreparationTask owner;owner.launch([&]{while(!cancelled.load())std::this_thread::yield();cleaned.store(true);});cancelled.store(true);}
    CHECK(cleaned.load());
}
TEST_CASE("N7 offline proof: command-clock stops before barrier; candidate keeps same5s from barrier") {
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    const DeadlineClock::time_point command{};BarrierCleanupDeadlineCandidate candidate;
    CHECK(durationElapsed(true,command+milliseconds(5007),command,5000));
    CHECK_FALSE(candidate.durationDue(command+milliseconds(5007),5000));
    candidate.barrierEstablished(command+milliseconds(6000));
    CHECK_FALSE(candidate.durationDue(command+milliseconds(10999),5000));
    CHECK(candidate.durationDue(command+milliseconds(11000),5000));
}
TEST_CASE("N7 offline proof: fresh receive deadlines renew cleanup; candidate anchors stop+3s") {
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    const DeadlineClock::time_point command{};const auto stop=command+milliseconds(5007);
    BarrierCleanupDeadlineCandidate candidate;candidate.stopRequested(stop);
    CHECK(responseDeadline(command,10000)>stop+milliseconds(3000));
    const auto lastCleanupError=stop+milliseconds(2388);
    CHECK(responseDeadline(lastCleanupError,3000)>stop+milliseconds(3000));
    CHECK_FALSE(candidate.cleanupDue(stop+milliseconds(2999)));
    candidate.stopRequested(lastCleanupError); // repeated error/stop cannot reset anchor
    CHECK(candidate.cleanupDue(stop+milliseconds(3000)));
}
