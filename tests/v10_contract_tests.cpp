#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "rev9_contract.h"
#include "report_export.h"
#include "report_diff.h"
#include <fstream>
#include <algorithm>
using namespace analyzer;

namespace {
Json offlineBasic(){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json r;f>>r;
 r["evidence"].erase(std::remove_if(r["evidence"].begin(),r["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),r["evidence"].end());
 return r;
}
Json makeCompleteRev9Obs(const Json& basic,bool x86,bool multiProc,bool withReg,bool withCrtExt){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json seed;f>>seed;auto oldB=seed.at("behavioralObservation");
 auto b=rev9::emptyObservation("complete");
 const std::string arch=x86?"x86":"x64";
 b["session"]="behavior:"+std::string(32,'a');
 b["backend"]=rev9::backendDescriptor(std::string(64,'b'),std::string(64,'c'),arch);
 b["process"]=oldB.at("process");
 b["process"]["architecture"]=arch;
 b["process"]["processEvidenceId"]=rev9::processEvidence(b,b["process"])["id"];
 Json rootRec=b["process"];rootRec["parentPid"]=0;rootRec["role"]="root";rootRec["ready"]=true;
 b["processes"].push_back(rootRec);
 if(multiProc){
  Json childRec={{"processId","p:8888:123456789"},{"pid",8888},{"parentPid",rootRec["pid"]},{"creationTimeTicks","123456789"},{"architecture",arch},{"role","child"},{"imagePath",nullptr},{"applicationSha256",nullptr},{"ready",true},{"processEvidenceId",""}};
  childRec["processEvidenceId"]=rev9::processEvidence(b,childRec)["id"];
  b["processes"].push_back(childRec);
  b["childPropagation"]={{"requested",true},{"maxProcesses",16},{"attempted",1},{"succeeded",1},{"skipped",0}};
 }
 b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",true},{"gate","closed"},{"openedQpc","100"},{"closedQpc","500"},{"inflight",0},{"quiescence","confirmed"},{"drain","confirmed"},{"counterConsistency",true},{"integrity","complete"},{"startupCovered",true},{"closeReason","target_exited"}};
 b["cleanup"]={{"status","confirmed"},{"targetExited",true},{"resourcesReleased",true},{"jobObjectBound",true}};
 const auto& m0=basic.at("runtimeObservation").at("modules").at(0);
 Json caller={{"status","resolved"},{"name",m0.at("name")},{"path",m0.at("path")},{"moduleEvidenceId",m0.at("evidenceId")},{"reason",nullptr}};
 Json ev={{"eventId",b["session"].get<std::string>()+":event:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture",arch},{"tid",42},{"sequence",1},{"qpcTicks","200"},{"receivedAt","2026-10-07T00:00:00.000Z"},{"apiId",0},{"api","GetLocalTime"},{"timezoneArgument","not_applicable"},{"timezoneContext","system_default_requested"},{"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}};
 ev["evidenceId"]=rev9::apiEvidence(b,ev)["id"];b["events"].push_back(ev);
 if(withCrtExt){
  b["extendedApis"]={{"requested",true},{"attachedApis",Json::array({"RtlQueryTimeZoneInformation","_tzset","_localtime64_s"})}};
  Json extEv={{"eventId",b["session"].get<std::string>()+":event:2"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture",arch},{"tid",42},{"sequence",2},{"qpcTicks","210"},{"receivedAt","2026-10-07T00:00:00.000Z"},{"apiId",11},{"api","_tzset"},{"timezoneArgument","not_applicable"},{"timezoneContext","system_default_requested"},{"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}};
  extEv["evidenceId"]=rev9::apiEvidence(b,extEv)["id"];b["events"].push_back(extEv);
 }
 b["loss"]={{"produced",b["events"].size()},{"consumed",b["events"].size()},{"retained",b["events"].size()},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
 if(withReg){
  Json rev={{"eventId",b["session"].get<std::string>()+":reg:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture",arch},{"tid",42},{"sequence",1},{"qpcTicks","250"},{"receivedAt","2026-10-07T00:00:00.000Z"},{"regApiId",2},{"regApi","RegQueryValueExW"},{"keyCategory","time_zone_information"},{"keyPath","HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"},{"valueName","TimeZoneKeyName"},{"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}};
  rev["evidenceId"]=rev9::registryEvidence(b,rev)["id"];b["registryEvents"].push_back(rev);
  b["registryLoss"]={{"produced",1},{"consumed",1},{"retained",1},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
  b["registryFindings"]["requested"]=true;
 }
 return b;
}
}

TEST_CASE("V10 Revision9 processModel, evidence-backed recommendations, and extended API contract"){
 auto basic=offlineBasic();
 Result res{basic,0};
 rev9::projectReport(res,{rev9::Request::Entry::run},makeCompleteRev9Obs(basic,true,true,true,true),true);
 CHECK(res.exitCode==0);
 CHECK_NOTHROW(rev9::validateReport(res.report));
 CHECK(res.report["schemaRevision"]==9);
 CHECK(res.report["analyzerVersion"]=="1.0.0");
 CHECK(res.report["rulesetVersion"]=="1.0-r1");
 CHECK(res.report["processModel"]["type"]=="multi_process_observed");
 CHECK(res.report["processModel"]["observedProcessCount"]==2);
 CHECK(res.report["processModel"]["hasChildProcesses"]==true);
 std::set<std::string> recIds;
 for(const auto& rec:res.report["recommendedAdapters"])recIds.insert(rec.at("adapterId").get<std::string>());
 CHECK(recIds.count("win32_tz_api_hook")==1);
 CHECK(recIds.count("win32_tz_registry_redirect")==1);
 CHECK(recIds.count("crt_tz_env_override")==1);
 CHECK(recIds.count("wow64_x86_adapter_required")==1);
 CHECK(recIds.count("multi_process_propagation_required")==1);

 // Tampering with recommendations or empty evidence MUST fail Rev9 validator
 {auto bad=res.report;bad["recommendedAdapters"][0]["supportingEvidenceIds"]=Json::array();CHECK_THROWS(rev9::validateReport(bad));}
 {auto bad=res.report;bad["recommendedAdapters"].clear();CHECK_THROWS(rev9::validateReport(bad));}

 // Backward compat: historical rev6 report passes rev9::validateAnyReport
 std::ifstream orig(ANALYZER_WPC_READONLY_BASIS);Json rev6Report;orig>>rev6Report;
 CHECK_NOTHROW(rev9::validateAnyReport(rev6Report));
}

TEST_CASE("V10 Markdown/HTML exporters escape untrusted text and diff detects deltas"){
 CHECK(v10::escapeHtml("<script>alert(\"x&y\")</script>")=="&lt;script&gt;alert(&quot;x&amp;y&quot;)&lt;/script&gt;");
 auto basic=offlineBasic();
 Result before{basic,0},after{basic,0};
 rev9::projectReport(before,{rev9::Request::Entry::run},makeCompleteRev9Obs(basic,false,false,false,false),true);
 rev9::projectReport(after,{rev9::Request::Entry::run},makeCompleteRev9Obs(basic,false,true,true,true),true);
 const auto md=v10::renderMarkdown(after.report);
 CHECK(md.find("# Analyzer Report")!=std::string::npos);
 CHECK(md.find("win32_tz_api_hook")!=std::string::npos);
 CHECK(md.find("win32_tz_registry_redirect")!=std::string::npos);
 const auto html=v10::renderHtml(after.report);
 CHECK(html.find("<!DOCTYPE html>")!=std::string::npos);
 CHECK(html.find("win32_tz_registry_redirect")!=std::string::npos);
 CHECK(html.find("<script") == std::string::npos);

 const auto diff=v10::diffReports(before.report,after.report);
 CHECK(diff["summary"]["hasBehavioralChanges"]==true);
 CHECK(diff["behavioralChanges"]["addedApis"]==Json::array({"_tzset"}));
 CHECK(diff["behavioralChanges"]["addedRegistryKeys"].size()==1);
 CHECK(diff["recommendationChanges"]["processModelBefore"]=="single_process_observed");
 CHECK(diff["recommendationChanges"]["processModelAfter"]=="multi_process_observed");
 const auto diffMd=v10::renderDiffMarkdown(diff);
 CHECK(diffMd.find("# Analyzer Report Diff")!=std::string::npos);
}
