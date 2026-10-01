#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_worker_schedule.h"
#include "trace_host_deadlines.h"
#include "trace_initial_barrier.h"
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
    const DeadlineClock::time_point command{};TraceHostDeadlines candidate;
    CHECK(durationElapsed(true,command+milliseconds(5007),command,5000));
    CHECK_FALSE(candidate.durationDue(command+milliseconds(5007),5000));
    candidate.barrierEstablished(command+milliseconds(6000));
    CHECK_FALSE(candidate.durationDue(command+milliseconds(10999),5000));
    CHECK(candidate.durationDue(command+milliseconds(11000),5000));
}
TEST_CASE("N7 offline proof: fresh receive deadlines renew cleanup; candidate anchors stop+3s") {
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    const DeadlineClock::time_point command{};const auto stop=command+milliseconds(5007);
    TraceHostDeadlines candidate;candidate.stopRequested(stop);
    CHECK(responseDeadline(command,10000)>stop+milliseconds(3000));
    const auto lastCleanupError=stop+milliseconds(2388);
    CHECK(responseDeadline(lastCleanupError,3000)>stop+milliseconds(3000));
    CHECK_FALSE(candidate.cleanupDue(stop+milliseconds(2999)));
    candidate.stopRequested(lastCleanupError); // repeated error/stop cannot reset anchor
    CHECK(candidate.cleanupDue(stop+milliseconds(3000)));
    CHECK(candidate.capReceive(responseDeadline(command,10000))==stop+milliseconds(3000));
    CHECK(candidate.capReceive(responseDeadline(lastCleanupError,3000))==stop+milliseconds(3000));
}
TEST_CASE("N7 failure classification retains actual timeout rather than generic IPC") {
    using analyzer::trace::workerclient::driverFailureCode;
    CHECK(std::string(driverFailureCode("worker response timeout"))=="TRACE_TIMEOUT");
    CHECK(std::string(driverFailureCode("CLEANUP_UNCONFIRMED: absolute stop+3s deadline expired"))=="CLEANUP_UNCONFIRMED");
    CHECK(std::string(driverFailureCode("IPC read closed: pipe111"))=="IPC_ERROR");
    CHECK(std::string(driverFailureCode("actual unknown driver failure"))=="BACKEND_UNAVAILABLE");
}
TEST_CASE("N7 absolute cleanup caps an already-started long receive and all later partial frames") {
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    TraceHostDeadlines deadlines;const DeadlineClock::time_point epoch{};
    const auto startedBeforeStop=responseDeadline(epoch,10000);
    deadlines.stopRequested(epoch+milliseconds(5000));
    for(int frameAt:{5001,6500,7999}) {
        CHECK(deadlines.capReceive(startedBeforeStop)==epoch+milliseconds(8000));
        CHECK(deadlines.capReceive(responseDeadline(epoch+milliseconds(frameAt),3000))==epoch+milliseconds(8000));
    }
    CHECK(deadlines.cleanupDue(epoch+milliseconds(8000)));
    deadlines.barrierEstablished(epoch+milliseconds(6000));deadlines.barrierEstablished(epoch+milliseconds(7000));
    CHECK(deadlines.durationDue(epoch+milliseconds(11000),5000));
}
TEST_CASE("N7 initial barrier requires every initial accepted resolved window; late/duplicates cannot reset epoch") {
    analyzer::trace::InitialCoverageBarrier barrier;
    barrier.initialAccepted("p",{"initial-a","initial-b"});
    barrier.initialAccepted("q",{"initial-c"});
    CHECK_FALSE(barrier.complete({"p","q"}));
    barrier.windowAccepted("p","late-new-generation",true);CHECK_FALSE(barrier.complete({"p","q"}));
    barrier.windowAccepted("p","initial-a",true);barrier.windowAccepted("p","initial-a",true);
    barrier.windowAccepted("q","initial-c",true);CHECK_FALSE(barrier.complete({"p","q"}));
    barrier.windowAccepted("p","initial-b",false);CHECK_FALSE(barrier.complete({"p","q"}));
    barrier.windowAccepted("p","initial-b",true);REQUIRE(barrier.complete({"p","q"}));
    using namespace analyzer::trace::workerclient;using namespace std::chrono;
    TraceHostDeadlines clock;const DeadlineClock::time_point first{};clock.barrierEstablished(first);
    barrier.windowAccepted("p","initial-a",true);barrier.windowAccepted("p","late-new-generation",true);
    REQUIRE(barrier.complete({"p","q"}));clock.barrierEstablished(first+milliseconds(4000));
    CHECK(clock.durationDue(first+milliseconds(5000),5000));
}
TEST_CASE("N7 unavailable/failed initial bindings cannot fabricate a barrier or coverage") {
    analyzer::trace::InitialCoverageBarrier barrier;
    barrier.initialAccepted("unavailable-only",{});CHECK_FALSE(barrier.complete({"unavailable-only"}));
    barrier.windowAccepted("unavailable-only","unregistered-placeholder",true);CHECK_FALSE(barrier.complete({"unavailable-only"}));
    barrier.initialAccepted("good",{"resolved-win32"});barrier.initialAccepted("failed",{"never-opened"});
    barrier.windowAccepted("good","resolved-win32",true);CHECK_FALSE(barrier.complete({"good","failed"}));
    CHECK(barrier.complete({"good","unavailable-only"}));
    CHECK(barrier.complete({"good"}));CHECK_FALSE(barrier.complete({}));
}
