#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_reg_hooks.h"
#include "rev10_contract.h"
#include "report_diff.h"
#include "report_export.h"
#include <fstream>
#include <algorithm>
#include <memory>
#include <set>
#include <cstring>
using namespace analyzer;
using namespace analyzer::m1;

namespace {
Json offlineBasic(){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json r;f>>r;
 r["evidence"].erase(std::remove_if(r["evidence"].begin(),r["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),r["evidence"].end());
 return r;
}

const wchar_t* g_stubKernelPath=nullptr;
HKEY g_nextRegOpen=nullptr;
HANDLE g_nextNtOpen=nullptr;

LONG NTAPI stubNtQueryKey(HANDLE,ULONG infoClass,PVOID buf,ULONG len,PULONG retLen){
 if(infoClass!=3||!g_stubKernelPath)return -1;
 const std::size_t chars=wcslen(g_stubKernelPath);
 const ULONG nameBytes=static_cast<ULONG>(chars*sizeof(WCHAR));
 const ULONG needBytes=static_cast<ULONG>(offsetof(NtKeyNameInformation,Name))+nameBytes;
 if(retLen)*retLen=needBytes;
 if(len<needBytes)return -1;
 auto* info=reinterpret_cast<NtKeyNameInformation*>(buf);
 info->NameLength=nameBytes;
 memcpy(info->Name,g_stubKernelPath,nameBytes);
 return 0;
}
LSTATUS APIENTRY stubRegOpenW(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY phk){if(phk)*phk=g_nextRegOpen;return ERROR_SUCCESS;}
LONG NTAPI stubNtOpenKey(PHANDLE keyHandle,ACCESS_MASK,NtObjectAttributes*){if(keyHandle)*keyHandle=g_nextNtOpen;return 0;}
LONG NTAPI stubNtOpenKeyEx(PHANDLE keyHandle,ACCESS_MASK,NtObjectAttributes*,ULONG){if(keyHandle)*keyHandle=g_nextNtOpen;return 0;}
LONG NTAPI stubNtQueryValueKey(HANDLE,NtUnicodeString*,ULONG,PVOID,ULONG,PULONG){return 0;}

Json makeCompleteRev10Obs(const Json& basic,bool withLdrMod,bool withCigSkip,bool withTzEnv){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json seed;f>>seed;auto oldB=seed.at("behavioralObservation");
 auto b=rev10::emptyObservation("complete");
 b["session"]="behavior:"+std::string(32,'d');
 b["backend"]=rev10::backendDescriptor(std::string(64,'b'),std::string(64,'c'),"x64");
 b["process"]=oldB.at("process");
 b["process"]["architecture"]="x64";
 b["process"]["processEvidenceId"]=rev10::processEvidence(b,b["process"])["id"];
 Json rootRec=b["process"];rootRec["parentPid"]=0;rootRec["role"]="root";rootRec["ready"]=true;
 b["processes"].push_back(rootRec);
 b["tzEnvPresent"]=withTzEnv;
 b["childPropagation"]={
  {"requested",true},
  {"maxProcesses",64},
  {"attempted",withCigSkip?2:1},
  {"succeeded",1},
  {"skipped",withCigSkip?1:0},
  {"skipReasons",{{"cig",withCigSkip?1:0},{"crossArch",0},{"tableFull",0},{"other",0}}}
 };
 b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",true},{"gate","closed"},{"openedQpc","100"},{"closedQpc","500"},{"inflight",0},{"quiescence","confirmed"},{"drain","confirmed"},{"counterConsistency",true},{"integrity","complete"},{"startupCovered",true},{"closeReason","target_exited"}};
 b["cleanup"]={{"status","confirmed"},{"targetExited",true},{"resourcesReleased",true},{"jobObjectBound",true}};

 Json caller;
 if(withLdrMod){
  Json ml={
   {"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},
   {"name","icu.dll"},{"path","C:\\Windows\\System32\\icu.dll"},
   {"baseAddress","0x7ff810000000"},{"size",65536},{"qpcTicks","150"},
   {"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}
  };
  ml["evidenceId"]=rev10::moduleLoadEvidence(b,ml)["id"];
  b["moduleLoads"].push_back(ml);
  caller={{"status","resolved"},{"name","icu.dll"},{"path","C:\\Windows\\System32\\icu.dll"},{"moduleEvidenceId",ml["evidenceId"]},{"reason",nullptr}};
 }else{
  const auto& m0=basic.at("runtimeObservation").at("modules").at(0);
  caller={{"status","resolved"},{"name",m0.at("name")},{"path",m0.at("path")},{"moduleEvidenceId",m0.at("evidenceId")},{"reason",nullptr}};
 }

 b["extendedApis"]={{"requested",true},{"attachedApis",Json::array({"RtlQueryTimeZoneInformation","_tzset","_mktime64","_get_timezone"})}};
 Json ev1={
  {"eventId",b["session"].get<std::string>()+":event:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},
  {"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture","x64"},{"tid",42},{"sequence",1},{"qpcTicks","200"},{"receivedAt","2026-12-07T00:00:00.000Z"},
  {"apiId",10},{"api","EnumDynamicTimeZoneInformation"},{"timezoneArgument","not_applicable"},{"timezoneContext","system_default_requested"},
  {"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}
 };
 ev1["evidenceId"]=rev10::apiEvidence(b,ev1)["id"];
 b["events"].push_back(ev1);

 Json ev2={
  {"eventId",b["session"].get<std::string>()+":event:2"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},
  {"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture","x64"},{"tid",42},{"sequence",2},{"qpcTicks","210"},{"receivedAt","2026-12-07T00:00:00.000Z"},
  {"apiId",17},{"api","_mktime64"},{"timezoneArgument","not_applicable"},{"timezoneContext","system_default_requested"},
  {"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}
 };
 ev2["evidenceId"]=rev10::apiEvidence(b,ev2)["id"];
 b["events"].push_back(ev2);

 b["loss"]={{"produced",2},{"consumed",2},{"retained",2},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};

 Json rev={
  {"eventId",b["session"].get<std::string>()+":reg:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},
  {"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture","x64"},{"tid",42},{"sequence",1},{"qpcTicks","250"},{"receivedAt","2026-12-07T00:00:00.000Z"},
  {"regApiId",8},{"regApi","NtQueryValueKey"},{"keyCategory","time_zone_information"},{"keyPath","HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"},{"valueName","TimeZoneKeyName"},
  {"callerModule",caller},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}
 };
 rev["evidenceId"]=rev10::registryEvidence(b,rev)["id"];
 b["registryEvents"].push_back(rev);
 b["registryLoss"]={{"produced",1},{"consumed",1},{"retained",1},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
 b["registryFindings"]["requested"]=true;
 return b;
}
}

TEST_CASE("V11 WP2: 512-slot LRU RegLineageTable preserves hot slot 0 across 600 opens"){
 RegLineageTable table;
 HKEY hot=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x100001));
 table.track(hot,regCatTimeZoneInfo,"");
 BYTE cat=0;char sub[112]{};
 for(std::uintptr_t i=1;i<=600;++i){
  if(i%100==0)CHECK(table.lookup(hot,cat,sub)); // keep hot handle recently used
  table.track(reinterpret_cast<HKEY>(0x200000+i),regCatTimeZones,"UTC");
 }
 CHECK(table.lookup(hot,cat,sub));
 CHECK(cat==regCatTimeZoneInfo);
}

TEST_CASE("V11 WP2: NtQueryKey canonical path fallback and Native NtOpenKey/NtQueryValueKey probes"){
 RegLineageTable table;
 auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=55;s->creation=777;s->window=1;

 // Stepwise parent handle (not HKLM, not in table) resolved via NtQueryKey ControlSet001 expansion
 HKEY fakeParent=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x300001));
 HKEY outKey=nullptr;
 g_nextRegOpen=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x300002));
 g_stubKernelPath=L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\TimeZoneInformation";
 CHECK(callRegOpenKeyExW(s.get(),table,stubRegOpenW,fakeParent,L"TimeZoneInformation",0,KEY_READ,&outKey,0x4000,55,777,stubNtQueryKey)==ERROR_SUCCESS);
 CHECK(s->regCount==1);
 CHECK(s->regSlots[0].keyCategory==regCatTimeZoneInfo);

 // Native NtOpenKey + NtQueryValueKey on whitelisted key
 HANDLE hNt=nullptr;
 g_nextNtOpen=reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(0x400001));
 g_stubKernelPath=L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\UTC";
 NtObjectAttributes oa{};oa.Length=sizeof(oa);
 CHECK(callNtOpenKey(s.get(),table,stubNtOpenKey,&hNt,KEY_READ,&oa,0x4010,55,777,stubNtQueryKey)==0);
 wchar_t valStr[]=L"Std";
 NtUnicodeString usVal{static_cast<USHORT>(wcslen(valStr)*sizeof(wchar_t)),static_cast<USHORT>((wcslen(valStr)+1)*sizeof(wchar_t)),valStr};
 CHECK(callNtQueryValueKey(s.get(),table,stubNtQueryValueKey,hNt,&usVal,2,nullptr,0,nullptr,0x4020,55,777)==0);
 CHECK(s->regCount==3);
 CHECK(s->regSlots[1].regApi==6);
 CHECK(s->regSlots[2].regApi==8);
 CHECK(std::string(s->regSlots[2].valueName)=="Std");
 CHECK(validRegSlot(s->regSlots[1],*s,1,1));
 CHECK(validRegSlot(s->regSlots[2],*s,2,1));

 // Non-whitelisted NtOpenKeyEx must produce 0 events and untrack reused handle
 HANDLE hNon=nullptr;
 g_nextNtOpen=hNt; // simulate kernel handle reuse!
 g_stubKernelPath=L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
 CHECK(callNtOpenKeyEx(s.get(),table,stubNtOpenKeyEx,&hNon,KEY_READ,&oa,0,0x4030,55,777,stubNtQueryKey)==0);
 CHECK(callNtQueryValueKey(s.get(),table,stubNtQueryValueKey,hNon,&usVal,2,nullptr,0,nullptr,0x4040,55,777)==0);
 CHECK(s->regCount==3); // zero new events!

 // Guard suppression: nested call inside HookDepthGuard must not record
 {
  HookDepthGuard outerGuard;
  g_stubKernelPath=L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\TimeZoneInformation";
  CHECK(callNtOpenKey(s.get(),table,stubNtOpenKey,&hNt,KEY_READ,&oa,0x4050,55,777,stubNtQueryKey)==0);
 }
 CHECK(s->regCount==3);
 g_stubKernelPath=nullptr;
}

TEST_CASE("V11 WP1/WP3/WP4: Rev10 contract, moduleLoads, CIG skipReasons, icu.dll rec, and cross-rev diff"){
 auto basic=offlineBasic();
 Result res10{basic,0};
 rev10::projectReport(res10,{rev10::Request::Entry::run},makeCompleteRev10Obs(basic,true,true,true),true);
 CHECK(res10.exitCode==0);
 CHECK_NOTHROW(rev10::validateReport(res10.report));
 CHECK(res10.report["schemaRevision"]==10);
 CHECK(res10.report["analyzerVersion"]=="1.1.0");
 CHECK(res10.report["rulesetVersion"]=="1.1-r1");
 CHECK(res10.report["behavioralObservation"]["childPropagation"]["maxProcesses"]==64);
 CHECK(res10.report["behavioralObservation"]["childPropagation"]["skipReasons"]["cig"]==1);
 CHECK(res10.report["behavioralObservation"]["tzEnvPresent"]==true);
 CHECK(res10.report["behavioralObservation"]["moduleLoads"].size()==1);

 // KUSER_SHARED_DATA limitation must be present in both top-level limitations and capabilityResults[8]
 const auto& lims=res10.report["limitations"];
 CHECK(std::find(lims.begin(),lims.end(),Json("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE"))!=lims.end());
 const auto& capLims=res10.report["capabilityResults"][8]["limitations"];
 CHECK(std::find(capLims.begin(),capLims.end(),Json("KUSER_SHARED_DATA_DIRECT_READ_NOT_OBSERVABLE"))!=capLims.end());

 // Recommendations include win32_tz_api_hook, win32_tz_registry_redirect, crt_tz_env_override, and icu_tz_override (from icu.dll!)
 std::map<std::string,Json> recMap;
 for(const auto& rec:res10.report["recommendedAdapters"])recMap[rec.at("adapterId").get<std::string>()]=rec;
 CHECK(recMap.count("win32_tz_api_hook")==1);
 CHECK(recMap.count("win32_tz_registry_redirect")==1);
 CHECK(recMap.count("crt_tz_env_override")==1);
 CHECK(recMap.count("icu_tz_override")==1);
 CHECK(recMap["icu_tz_override"]["applicability"]=="suggested_by_static_and_runtime");

 // Tampering with skipReasons sum must fail Rev10 validator
 {
  auto bad=res10.report;
  bad["behavioralObservation"]["childPropagation"]["skipReasons"]["cig"]=0;
  CHECK_THROWS(rev10::validateReport(bad));
 }

 // Backward compatibility: historical rev6 AND rev9 reports pass rev10::validateAnyReport
 std::ifstream orig(ANALYZER_WPC_READONLY_BASIS);Json rev6Report;orig>>rev6Report;
 CHECK_NOTHROW(rev10::validateAnyReport(rev6Report));

 auto basicObs=basic;basicObs["analysis"]["stageStatus"].erase("behavioralObservation");
 Result res9{basicObs,0};
 rev9::projectReport(res9,{rev9::Request::Entry::observe},rev9::emptyObservation(),true);
 CHECK_NOTHROW(rev10::validateAnyReport(res9.report));

 // Cross-revision diff (rev9 -> rev10)
 const auto diff=v10::diffReports(res9.report,res10.report);
 CHECK(diff["before"]["schemaRevision"]==9);
 CHECK(diff["after"]["schemaRevision"]==10);
 CHECK(diff["summary"]["hasBehavioralChanges"]==true);

 // Markdown & HTML export parity for Rev10 fields (childPropagation/skipReasons, tzEnvPresent, moduleLoads)
 const auto md10=v10::renderMarkdown(res10.report);
 CHECK(md10.find("Child Propagation")!=std::string::npos);
 CHECK(md10.find("cig=`1`")!=std::string::npos);
 CHECK(md10.find("TZ Environment Variable Present")!=std::string::npos);
 CHECK(md10.find("Observed Dynamic Module Loads")!=std::string::npos);
 CHECK(md10.find("icu.dll")!=std::string::npos);

 const auto html10=v10::renderHtml(res10.report);
 CHECK(html10.find("<!DOCTYPE html>")!=std::string::npos);
 CHECK(html10.find("Child Propagation")!=std::string::npos);
 CHECK(html10.find("cig=<code>1</code>")!=std::string::npos);
 CHECK(html10.find("TZ Env Present: <code>true</code>")!=std::string::npos);
 CHECK(html10.find("Observed Dynamic Module Loads")!=std::string::npos);
 CHECK(html10.find("icu.dll")!=std::string::npos);
 CHECK(html10.find("<script")==std::string::npos);

 // Rev9 report (without tzEnvPresent / moduleLoads / skipReasons) still renders cleanly
 CHECK_NOTHROW((void)v10::renderMarkdown(res9.report));
 CHECK_NOTHROW((void)v10::renderHtml(res9.report));
}
