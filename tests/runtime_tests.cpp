#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "runtime.h"
#include <fstream>
#include <set>
#include <psapi.h>
using namespace analyzer;
struct Reset { Reset(){runtimeFaults()={};} ~Reset(){runtimeFaults()={};} };
static Result own(unsigned cycles=1){ObserveOptions o;o.pid=GetCurrentProcessId();o.cycles=cycles;o.intervalMs=0;return observe(o);}
static bool code(const Json& r,const std::string& c){for(auto& d:r["diagnostics"])if(d["code"]==c)return true;return false;}
TEST_CASE("RT-003 RT-013 RT-022 RT-023 real own process identity and snapshots"){
 Reset reset;auto result=own();auto&r=result.report;REQUIRE(result.exitCode==0);CHECK(r["runtimeObservation"]["status"]=="complete");CHECK(r["application"]["architecture"]=="unknown");CHECK(r["application"]["runtimeArchitecture"]=="x64");
 REQUIRE(r["runtimeObservation"]["processes"].size()==1);auto&p=r["runtimeObservation"]["processes"][0];CHECK(p["pid"]==GetCurrentProcessId());CHECK(p["creationTimeTicks"].is_string());CHECK(p["parentId"].is_null());
 std::set<std::string> ids;for(auto&e:r["evidence"]){CHECK(e["source"]=="runtime");CHECK(e["meaning"]=="snapshot_presence_only");CHECK(ids.insert(e["id"]).second);auto copy=e;copy.erase("id");CHECK(runtimeEvidenceId(copy)==e["id"].get<std::string>());}
 for(auto&e:r["runtimeObservation"]["events"]){CHECK(ids.count(e["evidenceId"]));CHECK((e["type"]=="process_observed"||e["type"]=="module_observed"));}
 REQUIRE(!r["runtimeObservation"]["modules"].empty());for(auto&m:r["runtimeObservation"]["modules"]){CHECK(m["architecture"]=="unknown");CHECK(m["architectureReason"]=="MODULE_ARCHITECTURE_NOT_VERIFIED");CHECK(m["baseAddress"].is_string());CHECK(ids.count(m["evidenceId"]));CHECK(m["processId"]==p["id"]);}
 CHECK(r["timezoneSources"]["win32Api"]=="unknown");CHECK(r["framework"]["type"]=="unknown");
}
TEST_CASE("RT-005 RT-006 invalid PID and controlled access denied"){
 Reset reset;ObserveOptions o;o.pid=MAXDWORD;o.cycles=1;auto r=observe(o);CHECK(r.exitCode==7);CHECK(code(r.report,"NOT_OBSERVED"));CHECK(r.report["evidence"].empty());runtimeFaults().denyRoot=true;auto d=own();CHECK(d.exitCode==7);CHECK(code(d.report,"ACCESS_DENIED"));CHECK(d.report["evidence"].empty());
}
TEST_CASE("RT-009 relation cannot associate newer parent or unknown creation time"){CHECK(runtimeParent(1,2));CHECK(runtimeParent(2,2));CHECK_FALSE(runtimeParent(3,2));CHECK_FALSE(runtimeParent(0,2));CHECK_FALSE(runtimeParent(1,0));}
TEST_CASE("RT-014 RT-015 module retries and failures preserve process facts"){
 Reset reset;runtimeFaults().badLength=2;CHECK(own().report["runtimeObservation"]["status"]=="complete");runtimeFaults().badLength=3;auto r=own();CHECK(r.report["runtimeObservation"]["status"]=="partial");CHECK(code(r.report,"MODULE_ENUMERATION_FAILED"));CHECK(r.report["runtimeObservation"]["modules"].empty());CHECK_FALSE(r.report["runtimeObservation"]["processes"].empty());
 runtimeFaults().moduleCycle=0;auto denied=own();CHECK(code(denied.report,"ACCESS_DENIED"));CHECK(denied.report["analysis"]["status"]=="partial");
  runtimeFaults()={};runtimeFaults().firstModuleCycle=0;auto first=own();CHECK(code(first.report,"MODULE_ENUMERATION_FAILED"));CHECK(first.report["runtimeObservation"]["modules"].empty());CHECK(first.report["runtimeObservation"]["cycles"][0]["moduleObservations"][0]["status"]=="partial");
 runtimeFaults()={};runtimeFaults().nextModuleCycle=0;auto next=own();CHECK(next.report["runtimeObservation"]["modules"].size()==1);CHECK(code(next.report,"MODULE_ENUMERATION_FAILED"));
}
TEST_CASE("RT-016 first snapshot failure vs later partial"){
 Reset reset;runtimeFaults().processCycle=0;auto r=own();CHECK(r.exitCode==7);CHECK(r.report["runtimeObservation"]["status"]=="failed");CHECK(r.report["evidence"].empty());runtimeFaults().processCycle=1;auto p=own(2);CHECK(p.exitCode==0);CHECK(p.report["runtimeObservation"]["status"]=="partial");CHECK_FALSE(p.report["evidence"].empty());
}
TEST_CASE("RT-024 RT-031 repeated observations bounded and handle stable"){
 Reset reset;auto first=own();PROCESS_MEMORY_COUNTERS_EX memoryBefore{},memoryAfter{};REQUIRE(GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memoryBefore),sizeof(memoryBefore)));DWORD before=0,after=0;REQUIRE(GetProcessHandleCount(GetCurrentProcess(),&before));for(int i=0;i<12;++i){auto r=own();CHECK(r.report["runtimeObservation"]["processes"][0]["id"]==first.report["runtimeObservation"]["processes"][0]["id"]);CHECK(r.report["runtimeObservation"]["sessionId"]!=first.report["runtimeObservation"]["sessionId"]);}REQUIRE(GetProcessHandleCount(GetCurrentProcess(),&after));CHECK(after<=before+1);REQUIRE(GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memoryAfter),sizeof(memoryAfter)));CHECK(memoryAfter.PrivateUsage<=memoryBefore.PrivateUsage+16*1024*1024);
 runtimeFaults().moduleLimit=1;auto capped=own();CHECK(code(capped.report,"BUDGET_EXCEEDED"));CHECK(capped.report["runtimeObservation"]["status"]=="partial");CHECK(capped.report["runtimeObservation"]["modules"].size()==1);
}
TEST_CASE("RT-002 RT-027 preserved baseline validation and malformed references"){
 for(auto& f:fs::directory_iterator(fs::path(ANALYZER_SOURCE_DIR)/L"samples/v0.1-baseline"))if(f.path().extension()==L".json"){
  std::ifstream in(f.path());Json r;in>>r;CHECK_NOTHROW(validateBaseline(r));auto copy=r;copy["evidence"].push_back(copy["evidence"][0]);CHECK_THROWS_AS(validateBaseline(copy),Error);copy=r;copy["framework"]["evidenceIds"].push_back("s:missing");CHECK_THROWS_AS(validateBaseline(copy),Error);copy=r;copy["evidence"][0]["source"]="runtime";CHECK_THROWS_AS(validateBaseline(copy),Error);
 }
}
TEST_CASE("RT-028 static envelope contains no runtime facts"){auto r=envelope(L"");CHECK(r["runtimeObservation"]["status"]=="not_run");CHECK(r["runtimeObservation"]["events"].empty());CHECK(r["capabilities"]["runtimeAnalysis"]==true);CHECK(r["capabilities"]["apiTrace"]==false);}

TEST_CASE("RT-013 UNKNOWN architecture is not fabricated from static or native assumption"){
 Reset reset;runtimeFaults().unknownArchitecture=true;auto r=own();CHECK(r.report["application"]["runtimeArchitecture"]=="unknown");CHECK(r.report["runtimeObservation"]["status"]=="partial");CHECK(code(r.report,"UNKNOWN"));CHECK_FALSE(r.report["runtimeObservation"]["processes"].empty());
}
TEST_CASE("RT-027 malformed baseline types and altered canonical evidence"){
 std::ifstream in(fs::path(ANALYZER_SOURCE_DIR)/L"samples/v0.1-baseline/winrar-report.json");Json r;in>>r;auto bad=r;bad["analysis"]=42;CHECK_THROWS_AS(validateBaseline(bad),Error);bad=r;bad["schemaRevision"]=3;CHECK_THROWS_AS(validateBaseline(bad),Error);bad=r;bad["evidence"][0]["value"]="altered";CHECK_THROWS_AS(validateBaseline(bad),Error);bad=r;bad.erase("rulesetVersion");CHECK_THROWS_AS(validateBaseline(bad),Error);
}
TEST_CASE("RT-012 RT-022 WOW64 duplicate snapshot entries normalize within cycle only"){
 Json a={{"pid",7},{"processId","p:7:10"},{"cycle",0},{"path","C:\\fixture.exe"},{"name","fixture.exe"},{"baseAddress","0x1000"},{"size",4096},{"observedAt","first"}};
 auto b=a;b["observedAt"]="later";auto c=a;c["baseAddress"]="0x2000";auto d=a;d["cycle"]=1;
 auto values=normalizeRuntimeModules({a,b,c,d});REQUIRE(values.size()==3);CHECK(values[0]["observedAt"]=="first");unsigned zero=0,one=0;for(auto&e:values){if(e["cycle"]==0)++zero;else ++one;}CHECK(zero==2);CHECK(one==1);
}
TEST_CASE("RT-026 partial module enumeration keeps static comparisons unknown"){
 Reset reset;wchar_t path[32768]{};REQUIRE(GetModuleFileNameW(nullptr,path,32768)>0);
 ObserveOptions o;o.pid=GetCurrentProcessId();o.exe=path;o.cycles=1;runtimeFaults().moduleCycle=0;
 auto result=observe(o);CHECK(result.exitCode==0);auto&r=result.report;CHECK(r["analysis"]["mode"]=="static_runtime");CHECK(r["analysis"]["status"]=="partial");CHECK(code(r,"ACCESS_DENIED"));
 REQUIRE_FALSE(r["runtimeObservation"]["comparisons"].empty());for(auto& c:r["runtimeObservation"]["comparisons"]){CHECK(c["status"]=="unknown");CHECK(c["runtimeEvidenceIds"].empty());}
 bool staticFound=false;for(auto& e:r["evidence"])if(e["source"]=="static")staticFound=true;CHECK(staticFound);
}
