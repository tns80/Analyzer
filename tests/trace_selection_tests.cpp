#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_selection.h"
using namespace analyzer;
using namespace analyzer::trace;
TEST_CASE("N7 REAL_OS self root freezes last Observer facts without rewriting runtime") {
    ObserveOptions options;options.pid=GetCurrentProcessId();options.intervalMs=0;
    IdentityLeases leases;const auto result=observeWithLeases(options,leases);REQUIRE(result.exitCode==0);
    const auto before=result.report;
    const auto frozen=freezeTraceSelection(result,leases,Scope::root);
    CHECK(frozen.observerCycle==2);REQUIRE(frozen.candidates.size()==1);
    CHECK(frozen.candidates==frozen.attemptQueue);CHECK(frozen.leases.front().identity==leases.front().identity);
    CHECK(frozen.candidates.front().processEvidenceId==leases.back().processEvidenceId);
    CHECK(result.report==before);CHECK_FALSE(frozen.frozenAt.empty());
}
TEST_CASE("N7 TR-028 TEST_SEAM frozen prefix is root first stable numeric PID/ticks max16") {
    std::vector<TargetIdentity> c;
    for(unsigned pid=100;pid<118;++pid)c.push_back({"p:"+std::to_string(pid)+":42",pid,"42","C:\\owned.exe",Architecture::x64,"r:fixture"});
    const auto original=c;
    std::reverse(c.begin(),c.end());const auto queue=frozenAttemptQueue(original[17].processId,c);
    REQUIRE(queue.size()==16);CHECK(queue.front()==original[17]);
    for(unsigned i=1;i<16;++i)CHECK(queue[i]==original[i-1]);
    CHECK(c.size()==18); // Sorting/truncation cannot mutate the independently frozen C.
    c.push_back(c.back());CHECK_THROWS_AS(frozenAttemptQueue(original[17].processId,c),Error);
    CHECK_THROWS_AS(frozenAttemptQueue("p:missing:42",original),Error);
}
TEST_CASE("N7 tick sorting uses exact strings beyond JS number precision") {
    std::vector<TargetIdentity> c={
        {"root",99,"1","C:\\owned.exe",Architecture::x64,"r:root"},
        {"b",5,"134351448216572251","C:\\owned.exe",Architecture::x64,"r:b"},
        {"a",5,"134351448216572250","C:\\owned.exe",Architecture::x64,"r:a"}};
    const auto q=frozenAttemptQueue("root",c);CHECK(q[1].processId=="a");CHECK(q[2].processId=="b");
}
