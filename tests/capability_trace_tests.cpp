#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "capability_report.h"
#include "trace_cli.h"
#include "trace_report.h"
#include "trace_report_projection.h"
#include <fstream>
using namespace analyzer;
namespace cap=analyzer::capability;
namespace {
struct Reset {Reset(){runtimeFaults()={};}~Reset(){runtimeFaults()={};}};
ObserveOptions own(bool stat=false){ObserveOptions o;o.pid=GetCurrentProcessId();o.cycles=1;o.intervalMs=0;if(stat){wchar_t path[32768];const auto n=GetModuleFileNameW(nullptr,path,32768);REQUIRE(n>0);o.exe.assign(path,n);}return o;}
trace::TraceOptions options(bool stat=false){trace::TraceOptions o;o.observation=own(stat);return o;}
void save(const char* name,const Json& value){auto p=fs::path(ANALYZER_CAP_EVIDENCE)/name;fs::create_directories(p.parent_path());const auto original=p;for(unsigned i=2;fs::exists(p);++i)p=original.parent_path()/(original.stem().string()+"-run"+std::to_string(i)+original.extension().string());std::ofstream f(p,std::ios::binary);f<<value.dump(2)<<'\n';REQUIRE(bool(f));}
}
TEST_CASE("CAP C11 real pid basic observation becomes unavailable partial8"){
 Reset reset;const auto out=trace::trace(options());CHECK(out.exitCode==8);CHECK(out.report.at("schemaRevision")==5);CHECK(out.report.at("analysis").at("status")=="partial");CHECK(out.report.at("runtimeObservation").at("status")=="complete");CHECK(out.report.at("capabilityResults").at(0).at("requested")==false);CHECK(out.report.at("capabilityResults").at(5).at("requested")==true);CHECK_NOTHROW(cap::validateReport(out.report));save("C11-real-own.json",out.report);
}
TEST_CASE("CAP C12 real exe facts and request set are retained"){
 Reset reset;const auto o=options(true);const auto stat=analyze(o.observation.exe);const auto out=trace::trace(o);CHECK(out.exitCode==8);for(const auto* key:{"staticAnalysis","framework","timezoneSources","timezoneSourceEvidence"})CHECK(out.report.at(key)==stat.report.at(key));std::size_t n=0;for(const auto& e:out.report.at("evidence"))if(e.at("source")=="static"){REQUIRE(n<stat.report.at("evidence").size());CHECK(e==stat.report.at("evidence").at(n++));}CHECK(n==stat.report.at("evidence").size());for(std::size_t i=0;i<9;++i)CHECK(out.report.at("capabilityResults").at(i).at("requested")==true);CHECK_NOTHROW(cap::validateReport(out.report));save("C12-real-own.json",out.report);
}
TEST_CASE("CAP C07 failed Observer with real runtime prefix or no basis keeps failure exits"){
 Reset reset;auto o=own();auto prefix=observe(o);REQUIRE(prefix.exitCode==0);REQUIRE(!prefix.report.at("runtimeObservation").at("processes").empty());
 // TEST_SEAM terminal ordinary failure after real collection; no fake Evidence.
 prefix.exitCode=7;prefix.report["runtimeObservation"]["status"]="failed";prefix.report["analysis"]["stageStatus"]["runtimeObservation"]="failed";diagnostic(prefix.report,"ACCESS_DENIED","error","runtimeObservation","Controlled terminal failure after real prefix",ERROR_ACCESS_DENIED);
 const auto facts=prefix.report.at("evidence");auto observed=prefix;cap::projectReport(observed,{cap::Request::Mode::observe,false,false});CHECK(observed.exitCode==7);CHECK(observed.report.at("analysis").at("status")=="partial");CHECK_NOTHROW(cap::validateReport(observed.report));
 const auto traced=cap::disabledTrace(std::move(prefix),o,trace::Scope::root,{});CHECK(traced.exitCode==8);CHECK(traced.report.at("analysis").at("status")=="partial");CHECK(traced.report.at("runtimeObservation").at("status")=="failed");CHECK(traced.report.at("evidence")==facts);save("C07-prefix-TEST_SEAM.json",traced.report);
 runtimeFaults().denyRoot=true;auto denied=observe(o);CHECK(denied.exitCode==7);cap::projectReport(denied,{cap::Request::Mode::observe,false,false});CHECK(denied.report.at("analysis").at("status")=="failed");const auto noBasis=trace::trace(options());CHECK(noBasis.exitCode==8);CHECK(noBasis.report.at("analysis").at("status")=="failed");CHECK(noBasis.report.at("capabilityResults").at(5).at("requested")==true);save("C07-no-basis-TEST_SEAM.json",noBasis.report);
 const auto withStatic=trace::trace(options(true));CHECK(withStatic.exitCode==8);CHECK(withStatic.report.at("analysis").at("status")=="partial");CHECK(withStatic.report.at("capabilityResults").at(5).at("status")=="FAILED");
}
TEST_CASE("CAP C15 argument and selection rejection retain original priority"){
 Reset reset;for(const auto& args:std::vector<std::vector<std::wstring>>{{},{L"--pid",L"0"},{L"--pid",L"1",L"--backend",L"frida"},{L"--exe",L"a",L"--baseline",L"b"},{L"--pid",L"1",L"--duration-ms",L"30001"}})CHECK_THROWS_AS(trace::parseTraceOptions(args),Error);
 auto o=options();o.observation.exe=(fs::path(ANALYZER_SOURCE_DIR)/"dist/Analyzer-0.1.0-win-x64/analyzer.exe").wstring();const auto mismatch=trace::trace(o);CHECK(mismatch.exitCode==7);CHECK(mismatch.report.at("capabilityResults").at(5).at("requested")==true);CHECK(mismatch.report.at("runtimeObservation").at("status")=="failed");save("C15-identity-mismatch.json",mismatch.report);
 auto bad=options();bad.observation.exe=(fs::path(ANALYZER_CAP_EVIDENCE)/"missing.exe").wstring();CHECK(trace::trace(bad).exitCode==3);
}
TEST_CASE("CAP C16 C17 fixed status source count and pointer falsifications rejected"){
 Reset reset;const auto report=trace::trace(options(true)).report;
 for(unsigned v=0;v<10;++v){auto bad=report;INFO(v);switch(v){case 0:bad["capabilityResults"][8]["status"]="COMPLETE";break;case 1:bad["analysis"]["status"]="complete";break;case 2:bad["capabilityResults"][5]["requested"]=false;break;case 3:bad["capabilityResults"][5]["evidenceProduced"]=999;break;case 4:bad["capabilityResults"][5]["outputPaths"]=Json::array({"/missing"});break;case 5:bad["capabilityResults"][1]["provider"]="frida";break;case 6:bad["capabilityResults"][2]["id"]=bad["capabilityResults"][1]["id"];break;case 7:bad["evidence"][0]["source"]="runtime";break;case 8:bad["timezoneSourceEvidence"]["win32Api"]=Json::array({"s:missing"});break;case 9:bad["evidence"].push_back(bad["evidence"][0]);break;}CHECK_THROWS_AS(cap::validateReport(bad),std::exception);}
 auto stat=analyze(own(true).exe);cap::projectReport(stat,{});CHECK(stat.report.at("analysis").at("status")=="complete");CHECK(stat.report.at("capabilityResults")[8]["availability"]=="UNAVAILABLE");CHECK(stat.report.at("capabilityResults")[8]["status"]=="NOT_REQUESTED");CHECK_NOTHROW(cap::validateReport(stat.report));
}
TEST_CASE("CAP C18 disabled native cannot claim session lossless window or cleanup"){
 Reset reset;const auto report=trace::trace(options()).report;
 for(unsigned v=0;v<7;++v){auto bad=report;switch(v){case 0:bad["trace"]["status"]="complete";break;case 1:bad["trace"]["sessionId"]="trace:00000000-0000-0000-0000-000000000000";break;case 2:bad["trace"]["loss"]={{"lossUnknown",false}};break;case 3:bad["trace"]["cleanup"]["status"]="complete";break;case 4:bad["trace"]["selection"]["frozenAt"]="2026-10-06T00:00:00Z";break;case 5:bad["traceFindings"]=Json::array({{{"status","not_observed_in_window"}}});break;case 6:bad["trace"]["diagnostics"][0]["nativeError"]=997;break;}CHECK_THROWS_AS(cap::validateReport(bad),std::exception);}
}
TEST_CASE("CAP C19 actual common fields and trace-only boundary encoding"){
 Reset reset;auto report=trace::trace(options(true)).report;using trace::reportprojection::encodedBytes;const auto base=cap::traceAdditionsBytes(report);const auto fields=encodedBytes(report.at("capabilityResults"));
 report["capabilityResults"][8]["reason"]["message"]=std::string(256,'\x01');CHECK_NOTHROW(cap::validateReport(report));const auto expanded=cap::traceAdditionsBytes(report);CHECK(expanded-base==encodedBytes(report.at("capabilityResults"))-fields);CHECK(expanded<encodedBytes(report));
 report["capabilityResults"][8]["reason"]["message"]=std::string(257,'x');CHECK_THROWS_AS(cap::validateReport(report),std::exception);
 report["capabilityResults"][8]["reason"]["message"]="Bounded summary";
 for(unsigned i=0;i<5;++i)report["capabilityResults"][8]["limitations"].push_back("TEST_LIMIT_"+std::to_string(i));CHECK_NOTHROW(cap::validateReport(report));
 report["capabilityResults"][8]["limitations"].push_back("TEST_LIMIT_PLUS_ONE");CHECK_THROWS_AS(cap::validateReport(report),std::exception);
 report["capabilityResults"][8]["limitations"].erase(8);report["capabilityResults"][8]["limitations"][7]=std::string(65,'A');CHECK_THROWS_AS(cap::validateReport(report),std::exception);
 CHECK(cap::traceAdditionsFit(50331648));CHECK_FALSE(cap::traceAdditionsFit(50331649));
 save("C19-measured.json",{{"capabilityBytes",fields},{"traceAdditionsBytes",base},{"fullReportBytes",encodedBytes(trace::trace(options(true)).report)},{"escapingDelta",expanded-base},{"exactBoundary",50331648},{"plusOne",50331649},{"classification","counter seam; no native facts or capacity campaign"}});
}
TEST_CASE("CAP C21 legacy revision4 validation remains strict"){
 std::ifstream f(fs::path(ANALYZER_SOURCE_DIR)/"artifacts/v0.3/r2/wp04-targeted-new-rc-20261005-215407/scenes/E01/report.json");Json old;f>>old;REQUIRE(bool(f));CHECK_NOTHROW(trace::validateTraceReport(old));auto bad=old;bad["trace"]["status"]="unavailable";CHECK_THROWS_AS(trace::validateTraceReport(bad),std::exception);bad=old;bad["capabilityResults"]=Json::array();CHECK_THROWS_AS(trace::validateTraceReport(bad),std::exception);
 for(const auto& file:fs::directory_iterator(fs::path(ANALYZER_SOURCE_DIR)/"samples/v0.1-baseline")){if(file.path().extension()!=L".json")continue;std::ifstream in(file.path());Json b;in>>b;CHECK_NOTHROW(validateBaseline(b));b["schemaRevision"]=5;CHECK_THROWS_AS(validateBaseline(b),Error);}
}
TEST_CASE("CAP C22 integrity rejection and controlled output failure do not succeed"){
 Reset reset;auto prior=observe(own());prior.report["evidence"]=42;CHECK_THROWS_AS(cap::disabledTrace(std::move(prior),own(),trace::Scope::root,{}),std::exception);
 const auto out=trace::trace(options());const auto dest=fs::path(ANALYZER_CAP_EVIDENCE)/"controlled-write-failure.json";testOutputFault(true);try{exportReport(dest.wstring(),out.report,trace::serializeTraceReport(out.report));FAIL("write failure returned success");}catch(const Error& e){CHECK(e.exitCode==6);}testOutputFault(false);CHECK_FALSE(fs::exists(dest));
}
