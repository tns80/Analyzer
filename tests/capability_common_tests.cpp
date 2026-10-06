#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "capability_report.h"
#include "trace_report.h"
#include "trace_report_projection.h"
#include <fstream>
using namespace analyzer;
namespace cap=analyzer::capability;
namespace {
struct Reset {Reset(){runtimeFaults()={};}~Reset(){runtimeFaults()={};testMetadataLimit(false);testProbeBudget(false);}};
ObserveOptions own(bool stat=false){ObserveOptions o;o.pid=GetCurrentProcessId();o.cycles=1;o.intervalMs=0;if(stat){wchar_t p[32768];const auto n=GetModuleFileNameW(nullptr,p,32768);REQUIRE(n>0);o.exe.assign(p,n);}return o;}
void save(const char* name,const Json& value){auto p=fs::path(ANALYZER_CAP_EVIDENCE)/name;fs::create_directories(p.parent_path());const auto original=p;for(unsigned i=2;fs::exists(p);++i)p=original.parent_path()/(original.stem().string()+"-run"+std::to_string(i)+original.extension().string());std::ofstream f(p,std::ios::binary);f<<value.dump(2)<<'\n';REQUIRE(bool(f));}
}
TEST_CASE("COMMON C07 C16 terminal failure preserves prefix and weakens negatives"){
 Reset reset;auto prefix=observe(own(true));REQUIRE(prefix.exitCode==0);
 const auto facts=prefix.report.at("evidence");bool negative=false;
 for(const auto& c:prefix.report.at("runtimeObservation").at("comparisons"))negative|=c.at("status")=="not_observed";
 REQUIRE(negative); // Real dormant companion file in this owned test directory.
 prefix.exitCode=7;prefix.report["runtimeObservation"]["status"]="failed";
 prefix.report["analysis"]["stageStatus"]["runtimeObservation"]="failed";
 diagnostic(prefix.report,"ACCESS_DENIED","error","runtimeObservation","TEST_SEAM terminal failure after real prefix",ERROR_ACCESS_DENIED);
 cap::projectReport(prefix,{cap::Request::Mode::observe,true,false});
 CHECK(prefix.exitCode==7);CHECK(prefix.report.at("analysis").at("status")=="partial");CHECK(prefix.report.at("evidence")==facts);
 for(const auto& c:prefix.report.at("runtimeObservation").at("comparisons"))CHECK(c.at("status")!="not_observed");
 CHECK_NOTHROW(cap::validateReport(prefix.report));save("terminal-prefix.json",prefix.report);
}
TEST_CASE("COMMON C10 C16 analyze and observe requested native isolation"){
 Reset reset;auto stat=analyze(own(true).exe);cap::projectReport(stat,{});REQUIRE(stat.exitCode==0);CHECK(stat.report.at("analysis").at("status")=="complete");CHECK_NOTHROW(cap::validateReport(stat.report));
 auto observed=observe(own(true));cap::projectReport(observed,{cap::Request::Mode::observe,true,false});CHECK(observed.exitCode==0);CHECK(observed.report.at("analysis").at("status")=="complete");CHECK_NOTHROW(cap::validateReport(observed.report));
 auto pid=observe(own());cap::projectReport(pid,{cap::Request::Mode::observe,false,false});CHECK_NOTHROW(cap::validateReport(pid.report));
 for(const auto* r:{&stat.report,&observed.report,&pid.report}){CHECK(r->at("schemaRevision")==5);CHECK_FALSE(r->contains("trace"));CHECK_FALSE(r->contains("traceFindings"));for(std::size_t i=0;i<10;++i){const auto& c=r->at("capabilityResults").at(i);bool asked=i<5?r!=&pid.report:i<7?r!=&stat.report:i==7?r==&observed.report:false;CHECK(c.at("requested")==asked);if(!asked){CHECK(c.at("status")=="NOT_REQUESTED");CHECK(c.at("origin")=="NONE");CHECK(c.at("evidenceProduced")==0);CHECK(c.at("outputPaths").empty());}}
  CHECK(r->at("capabilityResults").at(8).at("availability")=="UNAVAILABLE");CHECK(r->at("capabilityResults").at(9).at("availability")=="NOT_IMPLEMENTED");for(const auto& e:r->at("evidence"))CHECK(e.at("source")!="trace");}
 save("analyze-real.json",stat.report);save("observe-pid-real.json",pid.report);save("observe-static-real.json",observed.report);
}
TEST_CASE("COMMON C07 C16 basic nonfatal partial and ordinary failure exits"){
 Reset reset;testProbeBudget(true);auto stat=analyze(own(true).exe);cap::projectReport(stat,{});CHECK(stat.exitCode==0);CHECK(stat.report.at("analysis").at("status")=="partial");CHECK(cap::reliableBasis(stat.report));CHECK_NOTHROW(cap::validateReport(stat.report));testProbeBudget(false);
 runtimeFaults().moduleCycle=0;auto partial=observe(own(true));cap::projectReport(partial,{cap::Request::Mode::observe,true,false});CHECK(partial.exitCode==0);CHECK(partial.report.at("analysis").at("status")=="partial");CHECK(partial.report.at("capabilityResults").at(5).at("status")=="PARTIAL");CHECK_NOTHROW(cap::validateReport(partial.report));save("module-partial-TEST_SEAM.json",partial.report);
 runtimeFaults()={};runtimeFaults().denyRoot=true;
 for(bool s:{false,true}){auto failed=observe(own(s));cap::projectReport(failed,{cap::Request::Mode::observe,s,false});CHECK(failed.exitCode==7);CHECK(failed.report.at("analysis").at("status")== (s?"partial":"failed"));CHECK(failed.report.at("capabilityResults").at(5).at("requested")==true);CHECK(failed.report.at("capabilityResults").at(5).at("status")=="FAILED");CHECK_NOTHROW(cap::validateReport(failed.report));save(s?"failure-static-TEST_SEAM.json":"failure-no-L-TEST_SEAM.json",failed.report);}
}
TEST_CASE("COMMON C16 static derivation cannot become complete after producer failure"){
 Reset reset;auto failed=analyze(own(true).exe);REQUIRE(failed.exitCode==0);
 // Controlled terminal internal failure after real collectors, matching legacy
 // analyzer's error result: no invented facts, scores or API calls.
 failed.exitCode=5;diagnostic(failed.report,"INTERNAL_ERROR","error","internal","TEST_SEAM terminal derivation failure");
 failed.report["framework"]=envelope(L"").at("framework");for(auto& x:failed.report["timezoneSources"].items())x.value()="unknown";for(auto& x:failed.report["timezoneSourceEvidence"].items())x.value()=Json::array();
 cap::projectReport(failed,{});CHECK(failed.exitCode==5);CHECK(failed.report.at("analysis").at("status")=="partial");CHECK(failed.report.at("capabilityResults").at(4).at("status")=="UNAVAILABLE");CHECK(failed.report.at("capabilityResults").at(4).at("origin")=="NONE");CHECK_NOTHROW(cap::validateReport(failed.report));
}
TEST_CASE("COMMON C15 C17 request identity count pointers and correlation negatives"){
 Reset reset;auto out=observe(own(true));cap::projectReport(out,{cap::Request::Mode::observe,true,false});const auto report=out.report;CHECK_NOTHROW(cap::validateReport(report));
 for(unsigned v=0;v<18;++v){auto bad=report;INFO(v);switch(v){case 0:bad["capabilityResults"].erase(9);break;case 1:bad["capabilityResults"].push_back(bad["capabilityResults"][9]);break;case 2:std::swap(bad["capabilityResults"][1],bad["capabilityResults"][2]);break;case 3:bad["capabilityResults"][5]["provider"]="frida";break;case 4:bad["capabilityResults"][5]["requested"]=false;break;case 5:bad["capabilityResults"][8]["status"]="COMPLETE";break;case 6:bad["capabilityResults"][8]["origin"]="COLLECTED";break;case 7:bad["capabilityResults"][8]["outputPaths"]={"/trace"};break;case 8:bad["capabilityResults"][5]["evidenceProduced"]=UINT64_MAX;break;case 9:bad["capabilityResults"][5]["extra"]=true;break;case 10:bad["capabilityResults"][5]["outputPaths"]={"/runtimeObservation/modules"};break;case 11:bad["capabilityResults"][5]["outputPaths"]={"/runtimeObservation/processes","/runtimeObservation/processes"};break;case 12:bad["capabilityResults"][8]["reason"]["extra"]=true;break;case 13:bad["capabilityResults"][8]["reason"]["message"]=std::string(257,'x');break;case 14:bad["capabilityResults"][5]["limitations"]={"lowercase"};break;case 15:bad["capabilityResults"][5]["limitations"]={"DUPLICATE","DUPLICATE"};break;case 16:bad["evidence"].push_back(bad["evidence"][0]);break;case 17:bad["timezoneSourceEvidence"]["win32Api"]={"s:missing"};break;}CHECK_THROWS_AS(cap::validateReport(bad),std::exception);}
 bool weak=false;for(std::size_t i=0;i<report.at("runtimeObservation").at("comparisons").size();++i)if(report.at("runtimeObservation").at("comparisons").at(i).at("matchKind")=="name_only"){weak=true;auto bad=report;bad["runtimeObservation"]["comparisons"][i]["matchKind"]="exact_path";CHECK_THROWS_AS(cap::validateReport(bad),std::exception);break;}CHECK(weak);
 runtimeFaults().denyRoot=true;auto noL=observe(own());cap::projectReport(noL,{cap::Request::Mode::observe,false,false});noL.report["analysis"]["status"]="partial";CHECK_THROWS_AS(cap::validateReport(noL.report),std::exception);
}
TEST_CASE("COMMON C19 bounded shape canonical encoding and linked admission"){
 Reset reset;auto basic=observe(own(true));auto actual=cap::disabledTrace(std::move(basic),own(true),trace::Scope::root,{}).report;
 CHECK_NOTHROW(cap::validateReport(actual));const auto charge=cap::traceCharge(actual);const auto final=cap::traceAdditionsBytes(actual);CHECK(final==charge.normalBytes+charge.terminalBytes);CHECK(cap::traceChargeFits(charge));
 using namespace trace::reportprojection;
 // Safe admission seam starts with the production charge of this REAL basic
 // result/disabled projection. Offsets model already charged byte space, no
 // large allocation, native events or independently invented charging formula.
 const auto normalGap=normalCeiling-charge.normalBytes,terminalGap=terminalReserve-charge.terminalBytes;
 cap::TraceCharge exactCharge{charge.normalBytes+normalGap,charge.terminalBytes+terminalGap};CHECK(exactCharge.normalBytes+exactCharge.terminalBytes==appendedLimit);CHECK(cap::traceChargeFits(exactCharge));
 auto plus=exactCharge;++plus.normalBytes;CHECK_FALSE(cap::traceChargeFits(plus));plus=exactCharge;++plus.terminalBytes;CHECK_FALSE(cap::traceChargeFits(plus));CHECK_FALSE(cap::traceChargeFits({charge.normalBytes+normalGap+1,charge.terminalBytes}));CHECK_FALSE(cap::traceChargeFits({charge.normalBytes,charge.terminalBytes+terminalGap+1}));
 Json probes=Json::array();for(unsigned variant=0;variant<3;++variant){auto rows=actual.at("capabilityResults");for(std::size_t i=0;i<8;++i){rows[i]["reason"]={{"code",std::string(64,'A')},{"message",variant==0?std::string(256,'x'):variant==1?std::string(256,'\x01'):std::string()}};if(variant==2){std::string unicode;for(unsigned j=0;j<64;++j)unicode+="\xF0\x9F\x98\x80";rows[i]["reason"]["message"]=unicode;}if(i!=4&&i!=7)rows[i]["evidenceProduced"]=UINT64_MAX;
   rows[i]["limitations"]=Json::array();for(unsigned j=0;j<8;++j)rows[i]["limitations"].push_back(std::string(63,'L')+char('0'+j));}
  rows[8]["reason"]["message"]=rows[0]["reason"]["message"];for(unsigned j=0;j<5;++j)rows[8]["limitations"].push_back(std::string(63,'L')+char('0'+j));
  rows[9]["reason"]["message"]=rows[0]["reason"]["message"];rows[9]["limitations"]=Json::array();for(unsigned j=0;j<8;++j)rows[9]["limitations"].push_back(std::string(63,'L')+char('0'+j));
  CHECK_NOTHROW(cap::validateCapabilityResultsShape(rows));const auto serialized=trace::serializeTraceReport(rows);CHECK(serialized.size()==encodedBytes(rows)+1);CHECK(serialized.find("18446744073709551615")!=std::string::npos);probes.push_back({{"variant",variant},{"bytes",serialized.size()-1},{"capabilityResults",rows}});
  auto bad=rows;bad[0]["reason"]["message"]=std::string(257,'x');CHECK_THROWS_AS(cap::validateCapabilityResultsShape(bad),std::exception);bad=rows;bad[0]["reason"]["code"]=std::string(65,'A');CHECK_THROWS_AS(cap::validateCapabilityResultsShape(bad),std::exception);bad=rows;bad[0]["limitations"].push_back("PLUS_ONE");CHECK_THROWS_AS(cap::validateCapabilityResultsShape(bad),std::exception);bad=rows;bad[2]["outputPaths"].push_back("/application/name");CHECK_THROWS_AS(cap::validateCapabilityResultsShape(bad),std::exception);bad=actual;bad["capabilityResults"]=rows;CHECK_THROWS_AS(cap::validateReport(bad),std::exception);
 }
 save("C19-encoding-probes.json",{{"kind","REPRESENTATION_ONLY_NOT_REPORT_FACTS"},{"probes",probes}});save("C19-real-trace-projection.json",actual);save("C19-linked-charge.json",{{"normalBytes",charge.normalBytes},{"terminalBytes",charge.terminalBytes},{"appendedBytes",final},{"wholeBytes",encodedBytes(actual)},{"normalGap",normalGap},{"terminalGap",terminalGap},{"exactFinal",exactCharge.normalBytes+exactCharge.terminalBytes},{"plusOneRejected",true},{"commonFieldsChargedNormal",true}});
}
TEST_CASE("COMMON C21 legacy revisions remain separate"){
 std::ifstream f(fs::path(ANALYZER_SOURCE_DIR)/"artifacts/v0.3/r2/wp04-targeted-new-rc-20261005-215407/scenes/E01/report.json");Json old;f>>old;REQUIRE(bool(f));CHECK_NOTHROW(trace::validateTraceReport(old));CHECK_THROWS_AS(cap::validateReport(old),std::exception);
 old["trace"]["status"]="unavailable";CHECK_THROWS_AS(trace::validateTraceReport(old),std::exception);
 const auto first=fs::directory_iterator(fs::path(ANALYZER_SOURCE_DIR)/"samples/v0.1-baseline");std::ifstream b(first->path());Json base;b>>base;REQUIRE(bool(b));CHECK_NOTHROW(validateBaseline(base));base["schemaRevision"]=5;CHECK_THROWS_AS(validateBaseline(base),Error);
}
