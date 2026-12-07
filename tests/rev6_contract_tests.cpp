#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "rev6_contract.h"
#include "capability_report.h"
#include "trace_report.h"
#include "runtime.h"
#include <fstream>
using namespace analyzer;
namespace v=analyzer::rev6;
namespace {
Json read(const fs::path& p){std::ifstream f(p,std::ios::binary);Json j;f>>j;if(!f)throw std::runtime_error("Cannot read offline input: "+p.string());return j;}
fs::path repoRoot(){return fs::path(ANALYZER_SOURCE_ROOT);}
Json oldReport(const char* mode){
 auto x=read(repoRoot()/"tests/data/wp_c_basis_report.json");
 x.erase("request");x.erase("behavioralObservation");x.erase("trace");x.erase("traceFindings");
 x["evidence"].erase(std::remove_if(x["evidence"].begin(),x["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),x["evidence"].end());
 x["analysis"].erase("exitCode");x["analysis"].erase("exitFacts");x["analysis"]["stageStatus"].erase("behavioralObservation");x["analysis"]["stageStatus"].erase("trace");
 x["diagnostics"].erase(std::remove_if(x["diagnostics"].begin(),x["diagnostics"].end(),[](const Json& d){return d.value("stage","")=="behavioralObservation";}),x["diagnostics"].end());
 x["analyzerVersion"]="0.3.0";x["schemaRevision"]=5;
 const std::string m(mode);
 if(m=="analyze-positive"){
  x["evidence"].erase(std::remove_if(x["evidence"].begin(),x["evidence"].end(),[](const Json& e){return e.value("source","")=="runtime";}),x["evidence"].end());
  x["runtimeObservation"]=runtimeEmpty();x["analysis"]["stageStatus"].erase("runtimeObservation");x["analysis"]["mode"]="static";
  x["capabilities"]={{"staticAnalysis",true},{"runtimeAnalysis",true},{"apiTrace",false},{"registryTrace",false}};
  x["limitations"]=Json::array({"STATIC_ONLY"});
  Result r{x,0};capability::projectReport(r,{capability::Request::Mode::analyze,true,false});capability::validateReport(r.report);return r.report;
 }
 Result obs{x,0};capability::projectReport(obs,{capability::Request::Mode::observe,true,false});capability::validateReport(obs.report);
 if(m=="observe")return obs.report;
 if(m=="trace-disabled"){
  ObserveOptions o;o.exe=wide(obs.report.at("application").at("path").get<std::string>());o.cycles=1;o.intervalMs=0;
  auto dis=capability::disabledTrace(obs,o,trace::Scope::root,{});capability::validateReport(dis.report);return dis.report;
 }
 throw std::invalid_argument("Unknown offline report mode: "+m);
}
struct Cases {
 Json list=Json::array();
 ~Cases(){fs::path p=fs::path(ANALYZER_REV6_CASE_ROOT)/"synthetic-cases.json";fs::create_directories(p.parent_path());std::ofstream f(p);f<<Json{{"kind","OFFLINE_CONTRACT_CASES_NO_RUNTIME_EVIDENCE"},{"runtimeAcceptance","A01-A15 NOT_RUN"},{"cases",list}}.dump(2)<<'\n';}
 void good(const std::string& name,const Json& r){INFO(name);CHECK_NOTHROW(v::validateReport(r));list.push_back({{"name",name},{"relationshipValid",true},{"schemaValid",true},{"report",r}});}
 void bad(const std::string& name,const Json& r,bool shapeValid=true){INFO(name);CHECK_THROWS_AS(v::validateReport(r),std::exception);list.push_back({{"name",name},{"relationshipValid",false},{"schemaValid",shapeValid},{"report",r}});}
};
Cases cases;
v::Request query(v::Request::Entry e,v::Request::Input i=v::Request::Input::exe,bool pid=false){return {e,i,pid};}
Json observation(const Json& basis,unsigned events,bool complete=true){
 auto b=v::emptyObservation();b["status"]=complete?"complete":"partial";b["session"]="behavior:"+std::string(32,'a');b["backend"]=v::backendDescriptor(std::string(64,'b'),std::string(64,'c'));
 const auto& rootProcess=basis.at("runtimeObservation").at("processes").at(0);
 b["process"]={{"processId",rootProcess.at("id")},{"pid",rootProcess.at("pid")},{"creationTimeTicks",rootProcess.at("creationTimeTicks")},{"architecture","x64"},{"imagePath",basis.at("application").at("path")},{"applicationSha256",basis.at("application").at("sha256")},{"processEvidenceId",""}};
 b["window"]={{"id",b.at("session").get<std::string>()+":window:1"},{"ready",true},{"gate",complete?"closed":"open"},{"openedQpc","100"},{"closedQpc",complete?Json("200"):Json(nullptr)},{"inflight",0},{"quiescence",complete?"confirmed":"unconfirmed"},{"drain",complete?"confirmed":"unconfirmed"},{"counterConsistency",true},{"integrity",complete?"complete":"incomplete"}};
 b["cleanup"]={{"status",complete?"confirmed":"unconfirmed"},{"targetExited",complete},{"resourcesReleased",complete}};
 b["process"]["processEvidenceId"]=v::processEvidence(b).at("id");
 for(unsigned i=0;i<events;++i){
  const unsigned aid=i%4;auto& p=b["process"];Json e={{"eventId",b.at("session").get<std::string>()+":event:"+std::to_string(i+1)},{"sessionId",b.at("session")},{"windowId",b.at("window").at("id")},{"backendDescriptorId",b.at("backend").at("id")},{"processId",p.at("processId")},{"pid",p.at("pid")},{"creationTimeTicks",p.at("creationTimeTicks")},{"architecture","x64"},{"tid",42},{"sequence",i+1},{"qpcTicks","150"},{"receivedAt","2026-10-06T12:00:00.000Z"},{"apiId",aid},{"api",v::apis[aid]},{"timezoneArgument",aid==3?"non_null":"not_applicable"},{"timezoneContext",aid==3?"explicit_argument":"system_default_requested"},{"processEvidenceId",p.at("processEvidenceId")},{"evidenceId",""}};
  e["evidenceId"]=v::apiEvidence(b,e).at("id");b["events"].push_back(e);
 }
 b["loss"]={{"produced",events},{"consumed",events},{"retained",events},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};return b;
}
Result run(unsigned count=1,bool complete=true,v::ExitFacts f={}){auto basis=oldReport("observe");Result r{basis,0};v::projectReport(r,query(v::Request::Entry::run),observation(basis,count,complete),true,f);return r;}
}
TEST_CASE("A B C requested matrix and neutral availability") {
 auto stat=oldReport("analyze-positive");Result a{stat,0};v::projectReport(a,query(v::Request::Entry::analyze),v::emptyObservation(),true);cases.good("A-analyze",a.report);CHECK(a.exitCode==0);CHECK(a.report["capabilityResults"][8]["availability"]=="AVAILABLE");CHECK(a.report["capabilityResults"][8]["status"]=="NOT_REQUESTED");
 auto obs=oldReport("observe");
 for(auto entry:{v::Request::Entry::observe,v::Request::Entry::trace})for(auto input:{v::Request::Input::exe,v::Request::Input::pid})for(bool pid:{false,true}){
  if(input==v::Request::Input::pid&&!pid)continue;auto basic=obs;
  if(input==v::Request::Input::pid){basic["evidence"].erase(std::remove_if(basic["evidence"].begin(),basic["evidence"].end(),[](const Json& e){return e.at("source")=="static";}),basic["evidence"].end());basic["runtimeObservation"]["comparisons"]=Json::array();auto blank=envelope(L"");for(auto key:{"framework","staticAnalysis","timezoneSources","timezoneSourceEvidence","processModel"})basic[key]=blank[key];basic["analysis"]["stageStatus"]=blank["analysis"]["stageStatus"];basic["analysis"]["stageStatus"]["runtimeObservation"]="complete";}
  Result r{basic,0};auto q=query(entry,input,pid);v::projectReport(r,q);cases.good(std::string(entry==v::Request::Entry::observe?"B-observe":"C-trace")+(input==v::Request::Input::pid?"-pid":pid?"-exe-pid":"-exe"),r.report);
  for(unsigned i=0;i<10;++i)CHECK(r.report["capabilityResults"][i]["requested"]==(i<5?input!=v::Request::Input::pid:i<7?true:i==7?input!=v::Request::Input::pid:i==8?entry==v::Request::Entry::trace:false));
  CHECK(r.exitCode==(entry==v::Request::Entry::trace?8:0));
 }
 auto old=oldReport("trace-disabled");Result legacy{old,8};v::projectReport(legacy,query(v::Request::Entry::trace));cases.good("C-existing-legacy-projection",legacy.report);CHECK(legacy.report["capabilityResults"][8]["reason"]["code"]=="BEHAVIORAL_OBSERVATION_REQUIRES_RUN");CHECK_FALSE(legacy.report.contains("trace"));
}
TEST_CASE("D E F truthful complete positive zero and partial prefix") {
 auto d=run(4);cases.good("D-positive",d.report);CHECK(d.report["analysis"]["status"]=="complete");CHECK(d.exitCode==0);CHECK(d.report["capabilityResults"][8]["evidenceProduced"]==5);
 auto z=run(0);cases.good("E-zero-complete",z.report);CHECK(z.exitCode==0);for(auto& f:z.report["behavioralObservation"]["findings"])CHECK(f["status"]=="not_observed_in_window");
 auto p=run(1,false);cases.good("F-prefix-partial",p.report);CHECK(p.exitCode==8);CHECK(p.report["behavioralObservation"]["findings"][0]["status"]=="observed");CHECK(p.report["behavioralObservation"]["findings"][1]["status"]=="unknown");CHECK(p.report["capabilityResults"][8]["evidenceProduced"]==2);
 auto basis=oldReport("observe");auto b=observation(basis,1);b["profile"]={{"id","v04-m1-getlocaltime-1"},{"apis",{"GetLocalTime"}}};Result m{basis,0};v::projectReport(m,query(v::Request::Entry::run),b,true);cases.good("D-M1-model-only",m.report);
 auto f=observation(basis,0,false);f["status"]="failed";Result fail{basis,0};v::projectReport(fail,query(v::Request::Entry::run),f,true);cases.good("F-source-failed-L",fail.report);CHECK(fail.exitCode==8);CHECK(fail.report["analysis"]["status"]=="partial");
 Result unavailable{basis,0};v::projectReport(unavailable,query(v::Request::Entry::run));cases.good("F-unavailable-L",unavailable.report);CHECK(unavailable.exitCode==8);
}
TEST_CASE("G H I J K L M closed identity profile and loss negatives") {
 auto positive=run(4).report,zero=run(0).report,partial=run(1,false).report;
 auto bad=partial;bad["behavioralObservation"]["findings"][1]["status"]="not_observed_in_window";cases.bad("G-incomplete-negative",bad);
 for(unsigned x=0;x<28;++x){bad=positive;switch(x){
 case 0:bad["capabilityResults"].erase(9);break;
 case 1:bad["capabilityResults"].push_back(bad["capabilityResults"][9]);break;
 case 2:std::swap(bad["capabilityResults"][0],bad["capabilityResults"][1]);break;
 case 3:bad["capabilityResults"][8]["id"]="trace.detours";break;
 case 4:bad["capabilityResults"][8]["source"]="runtime";break;
 case 5:bad["capabilityResults"][8]["provider"]="frida";break;
 case 6:bad["capabilityResults"][8]["requested"]=false;break;
 case 7:bad["capabilityResults"][8]["origin"]="NONE";break;
 case 8:bad["capabilityResults"][9]["requested"]=true;break;
 case 9:bad["behavioralObservation"]["events"][0]["pid"]=999;break;
 case 10:bad["behavioralObservation"]["events"][0]["creationTimeTicks"]="1";break;
 case 11:bad["behavioralObservation"]["events"][0]["sessionId"]="behavior:"+std::string(32,'d');break;
 case 12:bad["behavioralObservation"]["events"][0]["processEvidenceId"]="t:"+std::string(64,'0');break;
 case 13:bad["evidence"].push_back(bad["evidence"][0]);break;
 case 14:bad["evidence"].erase(bad["evidence"].size()-1);break;
 case 15:bad["behavioralObservation"]["events"][0]["apiId"]=4;break;
 case 16:bad["behavioralObservation"]["profile"]["apis"].push_back("SetLocalTime");break;
 case 17:bad["behavioralObservation"]["events"][0]["SYSTEMTIME"]={{"hour",1}};break;
 case 18:bad["behavioralObservation"]["process"]["pointerContents"]=true;break;
 case 19:bad["behavioralObservation"]["loss"]["lossUnknown"]=true;break;
 case 20:bad["behavioralObservation"]["window"]["quiescence"]="unconfirmed";break;
 case 21:bad["behavioralObservation"]["cleanup"]["targetExited"]=false;break;
 case 22:bad["behavioralObservation"]["events"][1]["sequence"]=1;break;
 case 23:bad["behavioralObservation"]["window"]["ready"]=false;break;
 case 24:bad["behavioralObservation"]["events"][3]["timezoneContext"]="system_default_requested";break;
 case 25:bad["behavioralObservation"]["process"]["applicationSha256"]=std::string(64,'0');break;
 case 26:bad["behavioralObservation"]["loss"]["produced"]=-1;break;
 case 27:bad["behavioralObservation"]["loss"]["consumed"]=99;break;}
 bool schemaValid=!(x==0||x==1||x==2||x==3||x==4||x==5||x==8||x==15||x==16||x==17||x==18||x==26);cases.bad("H-M-mutation-"+std::to_string(x),bad,schemaValid);}
 bad=zero;bad["behavioralObservation"]["window"]["integrity"]="incomplete";cases.bad("G-zero-false-complete",bad);
 auto basis=oldReport("observe");auto loss=observation(basis,1,false);loss["window"]["gate"]="closed";loss["window"]["closedQpc"]="200";loss["window"]["quiescence"]="confirmed";loss["window"]["drain"]="confirmed";loss["window"]["integrity"]="incomplete";loss["cleanup"]={{"status","confirmed"},{"targetExited",true},{"resourcesReleased",true}};loss["loss"]["produced"]=3;loss["loss"]["queueLoss"]=1;loss["loss"]["contentionLoss"]=1;loss["loss"]["droppedKnown"]=2;Result l{basis,0};v::projectReport(l,query(v::Request::Entry::run),loss,true);cases.good("M-known-loss-prefix",l.report);CHECK(l.exitCode==8);
}
TEST_CASE("N O P Q revision isolation baseline boundary and stable IDs") {
 auto five=oldReport("observe");CHECK_NOTHROW(v::validateAnyReport(five));CHECK_NOTHROW(capability::validateReport(five));auto old=five;old["capabilityResults"][8]["provider"]="detours";CHECK_THROWS_AS(v::validateAnyReport(old),std::exception);
 auto four=read(repoRoot()/"tests/data/rev6-fixtures/rev4-trace.json");CHECK_NOTHROW(v::validateAnyReport(four));four["behavioralObservation"]=v::emptyObservation();CHECK_THROWS_AS(v::validateAnyReport(four),std::exception);
 auto dir=repoRoot()/"samples/v0.1-baseline";auto base=read(dir/"winrar-report.json");CHECK_NOTHROW(validateBaseline(base));auto originalBase=base;for(int rev:{5,6}){base=originalBase;base["schemaRevision"]=rev;CHECK_THROWS_AS(validateBaseline(base),Error);}
 auto r=run(0).report;for(int rev:{0,1,2,3,7,99}){auto x=r;x["schemaRevision"]=rev;CHECK_THROWS_AS(v::validateAnyReport(x),std::exception);}
 auto s=oldReport("analyze-positive");auto originalFacts=s["evidence"];Result proj{s,0};v::projectReport(proj,query(v::Request::Entry::analyze));CHECK(proj.report["evidence"]==originalFacts);
 for(const auto& e:five["evidence"])if(e["source"]=="runtime"){auto x=e;x.erase("id");CHECK(e["id"]==runtimeEvidenceId(x));}
}
TEST_CASE("baseline requested variants and exit priority are frozen") {
 auto obs=oldReport("observe");auto base=read(repoRoot()/"samples/v0.1-baseline/winrar-report.json");
 // A baseline model uses the same immutable baseline fields; no disk admission occurs.
 for(bool pid:{false,true})for(auto entry:{v::Request::Entry::observe,v::Request::Entry::trace}){
  auto model=obs;model["staticBaseline"]=base;for(auto k:{"framework","staticAnalysis","timezoneSources","timezoneSourceEvidence","processModel"})model[k]=base[k];model["application"]=base["application"];
  model["evidence"].erase(std::remove_if(model["evidence"].begin(),model["evidence"].end(),[](const Json& e){return e.at("source")=="static";}),model["evidence"].end());
  for(auto& e:base["evidence"])model["evidence"].push_back(e);model["runtimeObservation"]["comparisons"]=Json::array();model["runtimeObservation"]["status"]="partial";
  for(auto& k:model["analysis"]["stageStatus"].items())if(base["analysis"]["stageStatus"].contains(k.key()))k.value()=base["analysis"]["stageStatus"][k.key()];
  Result p{model,0};v::projectReport(p,query(entry,v::Request::Input::baseline,pid));cases.good(std::string("baseline-")+(entry==v::Request::Entry::trace?"trace":"observe")+(pid?"-pid":""),p.report);
  for(int i:{1,2,3,4})CHECK(p.report["capabilityResults"][i]["origin"]=="BASELINE_REUSED");
 }
 CHECK(v::exitCode({},false)==0);CHECK(v::exitCode({},true)==8);
 for(int code:{3,4,7}){v::ExitFacts f;f.input=code;f.internal=f.output=f.observe=true;CHECK(v::exitCode(f,true)==code);}
 v::ExitFacts f;f.internal=f.output=f.observe=true;CHECK(v::exitCode(f,true)==5);f.internal=false;CHECK(v::exitCode(f,true)==6);f.output=false;CHECK(v::exitCode(f,true)==7);f.argument=true;CHECK(v::exitCode(f,true)==2);
 for(auto pair:std::array<std::pair<v::ExitFacts,int>,4>{{{v::ExitFacts{false,7},7},{v::ExitFacts{false,0,true},5},{v::ExitFacts{false,0,false,true},6},{v::ExitFacts{false,0,false,false,true},7}}}){
  auto r=run(1,false,pair.first);CHECK(r.exitCode==pair.second);cases.good("exit-precedence-"+std::to_string(pair.second),r.report);
 }
 Result noL{envelope(L""),0};v::projectReport(noL,query(v::Request::Entry::run));cases.good("no-L-failed8",noL.report);CHECK(noL.exitCode==8);CHECK(noL.report["analysis"]["status"]=="failed");
}
TEST_CASE("bounded serialization and manifest limits are contract checks only") {
 auto r=run(0);auto bytes=v::serializeReport(r.report);CHECK(bytes==trace::serializeTraceReport(r.report));CHECK(v::behavioralAdditionsBytes(r.report)<=v::additionBytes-v::terminalReserve);
 auto basis=oldReport("observe");auto b=observation(basis,1024);Result maximal{basis,0};v::projectReport(maximal,query(v::Request::Entry::run),b,true);cases.good("bounded-1024-offline-model",maximal.report);CHECK(v::behavioralAdditionsBytes(maximal.report)<=v::additionBytes-v::terminalReserve);
 auto over=observation(basis,1025);Result excessive{basis,0};CHECK_THROWS_AS(v::projectReport(excessive,query(v::Request::Entry::run),over,true),std::exception);
 for(const auto* model:{&r.report,&maximal.report}){Json traceFacts=Json::array();for(const auto& fact:model->at("evidence"))if(fact.at("source")=="trace")traceFacts.push_back(fact);Json projection={{"behavioralObservation",model->at("behavioralObservation")},{"evidence",traceFacts},{"capabilityResults",Json::array({model->at("capabilityResults").at(8)})}};CHECK(v::behavioralAdditionsBytes(*model)==trace::serializeTraceReport(projection).size()-1);}
 CHECK(v::mappingBytes==65536);CHECK(v::queueSlots==256);CHECK(v::slotBytes==96);
}

TEST_CASE("Supplemental zero/failed integrity snapshot nullness and priority"){
 auto invalidSelector=run(0).report;invalidSelector["request"]={{"entry","observe"},{"input","pid"},{"pidSelected",false}};cases.bad("missing-explicit-pid-selector",invalidSelector);
 auto basis=oldReport("observe");auto b=observation(basis,0);b["status"]="failed";Result failed{basis,0};v::projectReport(failed,query(v::Request::Entry::run),b,true);cases.good("failed-zero-remains-unknown",failed.report);CHECK(failed.exitCode==8);for(const auto& f:failed.report["behavioralObservation"]["findings"])CHECK(f["status"]=="unknown");
 auto wrong=run(1,false).report;wrong["behavioralObservation"]["window"]["integrity"]="complete";cases.bad("partial-false-window-integrity",wrong);
 wrong=run(1).report;wrong["runtimeObservation"]["selection"]["pid"]=999;cases.bad("run-wrong-snapshot-root",wrong);
 b=observation(basis,4);auto& e=b["events"][3];e["timezoneArgument"]="null";e["timezoneContext"]="system_default_requested";e["evidenceId"]=v::apiEvidence(b,e).at("id");Result nullArg{basis,0};v::projectReport(nullArg,query(v::Request::Entry::run),b,true);cases.good("fourth-API-null-argument",nullArg.report);
 Result noL{envelope(L""),0};v::projectReport(noL,query(v::Request::Entry::trace,v::Request::Input::pid,true));cases.good("legacy-trace-no-L-failed8",noL.report);CHECK(noL.exitCode==8);CHECK(noL.report["analysis"]["status"]=="failed");
 auto five=oldReport("observe");five["behavioralObservation"]=v::emptyObservation();CHECK_THROWS_AS(v::validateAnyReport(five),std::exception);
 wrong=run(0).report;wrong["behavioralObservation"]["window"]["ready"]=1;cases.bad("window-ready-type",wrong,false);
}
