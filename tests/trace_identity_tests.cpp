#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_identity.h"
using namespace analyzer;
using namespace analyzer::trace;

TEST_CASE("N6 TR-019 current last-cycle Observer evidence and same retained lease") {
    ObserveOptions options;options.pid=GetCurrentProcessId();options.intervalMs=0;
    IdentityLeases leases;const auto result=observeWithLeases(options,leases);
    REQUIRE(result.exitCode==0);
    const auto selected=currentTraceRoot(result,leases);
    CHECK(selected.cycle==2);CHECK(selected.identity==leases.front().identity);
    const auto before=result.report;
    const auto target=traceTargetFromObservation(result.report,selected);
    CHECK(target.processId==selected.identity->id);CHECK(target.processEvidenceId==selected.processEvidenceId);
    CHECK(target.runtimeArchitecture==Architecture::x64);CHECK(result.report==before);
    CHECK_THROWS_AS(traceTargetFromObservation(result.report,leases.front()),Error);
}
TEST_CASE("N6 TR-019 TR-020 TEST_SEAM identity and historical reference negatives") {
    ObserveOptions options;options.pid=GetCurrentProcessId();options.cycles=1;
    IdentityLeases leases;auto result=observeWithLeases(options,leases);REQUIRE(result.exitCode==0);
    auto selected=currentTraceRoot(result,leases);
    SUBCASE("old report session") {result.report["runtimeObservation"]["sessionId"]="past";}
    SUBCASE("different evidence") {selected.processEvidenceId="r:past";}
    SUBCASE("wrong process path") {result.report["runtimeObservation"]["processes"][0]["path"]="C:\\wrong.exe";}
    SUBCASE("wrong ticks") {result.report["runtimeObservation"]["processes"][0]["creationTimeTicks"]="1";}
    SUBCASE("wrong architecture") {result.report["runtimeObservation"]["processes"][0]["runtimeArchitecture"]="x86";}
    SUBCASE("wrong PID") {result.report["runtimeObservation"]["processes"][0]["pid"]=1;}
    SUBCASE("forged evidence value") {result.report["evidence"][0]["meaning"]="api_usage";}
    SUBCASE("duplicate evidence") {result.report["evidence"].push_back(result.report["evidence"][0]);}
    SUBCASE("no retained handle") {selected.identity.reset();}
    CHECK_THROWS_AS(traceTargetFromObservation(result.report,selected),Error);
    CHECK_FALSE(result.report.contains("trace"));
}
TEST_CASE("N6 TR-020 TEST_SEAM PID reuse cannot reopen or relabel a retained handle") {
    ObserveOptions options;options.pid=GetCurrentProcessId();options.cycles=1;
    IdentityLeases leases;const auto observed=observeWithLeases(options,leases);REQUIRE(observed.exitCode==0);
    auto original=currentTraceRoot(observed,leases).identity;
    ProcessIdentityLease altered;HANDLE copy=INVALID_HANDLE_VALUE;
    REQUIRE(DuplicateHandle(GetCurrentProcess(),original->handle.h,GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS));
    altered.handle=Handle(copy);altered.pid=original->pid;altered.created=original->created;
    altered.path=original->path;altered.arch=original->arch;altered.id=original->id;
    SUBCASE("same PID new ticks") {++altered.created;altered.id="p:"+std::to_string(altered.pid)+":"+std::to_string(altered.created);}
    SUBCASE("other PID old ticks") {++altered.pid;}
    SUBCASE("other image") {altered.path=L"C:\\other.exe";}
    SUBCASE("supported but incorrect architecture") {altered.arch="x86";}
    CHECK_THROWS_AS(verifyIdentityLease(altered),Error);
    CHECK_NOTHROW(verifyIdentityLease(*original));
    CHECK_FALSE(runtimeParent(original->created+1,original->created));
}
TEST_CASE("N6 last partial cycle keeps known facts but failed later snapshot uses last successful cycle") {
    struct Reset {~Reset(){runtimeFaults()={};}} reset;
    ObserveOptions options;options.pid=GetCurrentProcessId();options.intervalMs=0;
    runtimeFaults().processCycle=2;IdentityLeases leases;
    const auto result=observeWithLeases(options,leases);REQUIRE(result.exitCode==0);
    CHECK(result.report["runtimeObservation"]["status"]=="partial");
    CHECK(currentTraceRoot(result,leases).cycle==1);
}
