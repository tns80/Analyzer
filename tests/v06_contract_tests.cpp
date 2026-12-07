#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_reg_hooks.h"
#include "rev8_contract.h"
#include <fstream>
#include <algorithm>
#include <memory>
using namespace analyzer;
using namespace analyzer::m1;

namespace {
constexpr DWORD sentinel=0x2468ace0;
HKEY fakeHandle1=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x11110001));
HKEY fakeHandle2=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x11110002));
HKEY fakeHandleOther=reinterpret_cast<HKEY>(static_cast<std::uintptr_t>(0x11110003));
HKEY nextOpenResult=nullptr;
LSTATUS APIENTRY stubOpenW(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY phk){CHECK(GetLastError()==sentinel);if(phk)*phk=nextOpenResult;SetLastError(31);return ERROR_SUCCESS;}
LSTATUS APIENTRY stubQueryW(HKEY,LPCWSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD){CHECK(GetLastError()==sentinel);SetLastError(32);return ERROR_SUCCESS;}
LSTATUS APIENTRY stubGetW(HKEY,LPCWSTR,LPCWSTR,DWORD,LPDWORD,PVOID,LPDWORD){CHECK(GetLastError()==sentinel);SetLastError(33);return ERROR_SUCCESS;}
LSTATUS APIENTRY stubClose(HKEY){return ERROR_SUCCESS;}

Json offlineBasic(){std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json r;f>>r;
 r["evidence"].erase(std::remove_if(r["evidence"].begin(),r["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),r["evidence"].end());return r;}
}

TEST_CASE("V06 whitelisted timezone registry matcher, lineage table, and non-whitelist rejection"){
 RegLineageTable table;
 BYTE cat=0;char sub[112]{};
 CHECK(matchWhitelistedHklmSubkey("SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",cat,sub));
 CHECK(cat==regCatTimeZoneInfo);CHECK(std::string(sub)=="");
 CHECK(matchWhitelistedHklmSubkey("\\system\\controlset001\\control\\timezoneinformation",cat,sub));
 CHECK(cat==regCatTimeZoneInfo);CHECK(std::string(sub)=="");
 CHECK(matchWhitelistedHklmSubkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\Pacific Standard Time",cat,sub));
 CHECK(cat==regCatTimeZones);CHECK(std::string(sub)=="Pacific Standard Time");
 // Non-whitelisted keys MUST be rejected!
 CHECK_FALSE(matchWhitelistedHklmSubkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",cat,sub));
 CHECK_FALSE(matchWhitelistedHklmSubkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time ZonesFake",cat,sub));
 CHECK_FALSE(matchWhitelistedHklmSubkey("SYSTEM\\CurrentControlSet\\Services\\Tcpip",cat,sub));

 auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=77;s->creation=999;s->window=1;
 // 1. Non-whitelisted open + query produces 0 events
 nextOpenResult=fakeHandleOther;
 SetLastError(sentinel);
 CHECK(callRegOpenKeyExW(s.get(),table,stubOpenW,HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",0,KEY_READ,&nextOpenResult,0x1000,77,999)==ERROR_SUCCESS);
 CHECK(GetLastError()==31);
 SetLastError(sentinel);
 CHECK(callRegQueryValueExW(s.get(),table,stubQueryW,fakeHandleOther,L"ProductName",nullptr,nullptr,nullptr,nullptr,0x1004,77,999)==ERROR_SUCCESS);
 CHECK(s->regCount==0);

 // 2. Whitelisted open -> child open -> query -> close -> post-close query ignored
 HKEY out1=nullptr;nextOpenResult=fakeHandle1;
 SetLastError(sentinel);
 CHECK(callRegOpenKeyExW(s.get(),table,stubOpenW,HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones",0,KEY_READ,&out1,0x2000,77,999)==ERROR_SUCCESS);
 HKEY out2=nullptr;nextOpenResult=fakeHandle2;
 SetLastError(sentinel);
 CHECK(callRegOpenKeyExW(s.get(),table,stubOpenW,out1,L"UTC",0,KEY_READ,&out2,0x2004,77,999)==ERROR_SUCCESS);
 SetLastError(sentinel);
 CHECK(callRegQueryValueExW(s.get(),table,stubQueryW,out2,L"Std",nullptr,nullptr,nullptr,nullptr,0x2008,77,999)==ERROR_SUCCESS);
 SetLastError(sentinel);
 CHECK(callRegGetValueW(s.get(),table,stubGetW,HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",L"TimeZoneKeyName",0,nullptr,nullptr,nullptr,0x200c,77,999)==ERROR_SUCCESS);
 CHECK(callRegCloseKey(table,stubClose,out2)==ERROR_SUCCESS);
 // Query after close must NOT be recorded (prevents handle-reuse false positives)
 SetLastError(sentinel);
 CHECK(callRegQueryValueExW(s.get(),table,stubQueryW,out2,L"AfterClose",nullptr,nullptr,nullptr,nullptr,0x2010,77,999)==ERROR_SUCCESS);
 CHECK(s->regCount==4);
 CHECK(validRegSlot(s->regSlots[0],*s,0,1));
 CHECK(validRegSlot(s->regSlots[1],*s,1,1));
 CHECK(std::string(s->regSlots[1].subPath)=="UTC");
 CHECK(validRegSlot(s->regSlots[2],*s,2,1));
 CHECK(std::string(s->regSlots[2].valueName)=="Std");
 CHECK(validRegSlot(s->regSlots[3],*s,3,1));
 CHECK(s->regSlots[3].keyCategory==regCatTimeZoneInfo);
 CHECK(std::string(s->regSlots[3].valueName)=="TimeZoneKeyName");
}

TEST_CASE("V06 Revision8 contract: registry events, child propagation, x86 arch, and backward compatibility"){
 auto basic=offlineBasic();
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json seed;f>>seed;auto oldB=seed.at("behavioralObservation");
 auto b=rev8::emptyObservation("complete");
 b["session"]="behavior:"+std::string(32,'a');
 b["backend"]=rev8::backendDescriptor(std::string(64,'b'),std::string(64,'c'),"x86");
 b["process"]=oldB.at("process");
 b["process"]["architecture"]="x86";
 b["process"]["processEvidenceId"]=rev8::processEvidence(b,b["process"])["id"];
 Json rootRec=b["process"];rootRec["parentPid"]=0;rootRec["role"]="root";rootRec["ready"]=true;
 b["processes"].push_back(rootRec);
 Json childRec={{"processId","p:9999:123456789"},{"pid",9999},{"parentPid",rootRec["pid"]},{"creationTimeTicks","123456789"},{"architecture","x86"},{"role","child"},{"imagePath",nullptr},{"applicationSha256",nullptr},{"ready",true},{"processEvidenceId",""}};
 childRec["processEvidenceId"]=rev8::processEvidence(b,childRec)["id"];
 b["processes"].push_back(childRec);
 b["childPropagation"]={{"requested",true},{"maxProcesses",16},{"attempted",1},{"succeeded",1},{"skipped",0}};
 b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",true},{"gate","closed"},{"openedQpc","100"},{"closedQpc","500"},{"inflight",0},{"quiescence","confirmed"},{"drain","confirmed"},{"counterConsistency",true},{"integrity","complete"},{"startupCovered",true},{"closeReason","target_exited"}};
 b["cleanup"]={{"status","confirmed"},{"targetExited",true},{"resourcesReleased",true},{"jobObjectBound",true}};
 // Add child API event
 Json ev={{"eventId",b["session"].get<std::string>()+":event:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",childRec["processId"]},{"pid",childRec["pid"]},{"creationTimeTicks",childRec["creationTimeTicks"]},{"architecture","x86"},{"tid",55},{"sequence",1},{"qpcTicks","200"},{"receivedAt","2026-10-07T00:00:00.000Z"},{"apiId",0},{"api","GetLocalTime"},{"timezoneArgument","not_applicable"},{"timezoneContext","system_default_requested"},{"callerModule",rev8::unresolvedCaller("MODULE_SNAPSHOT_UNAVAILABLE")},{"processEvidenceId",childRec["processEvidenceId"]},{"evidenceId",""}};
 ev["evidenceId"]=rev8::apiEvidence(b,ev)["id"];b["events"].push_back(ev);
 b["loss"]={{"produced",1},{"consumed",1},{"retained",1},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
 // Add whitelisted registry event
 Json rev={{"eventId",b["session"].get<std::string>()+":reg:1"},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",rootRec["processId"]},{"pid",rootRec["pid"]},{"creationTimeTicks",rootRec["creationTimeTicks"]},{"architecture","x86"},{"tid",42},{"sequence",1},{"qpcTicks","250"},{"receivedAt","2026-10-07T00:00:00.000Z"},{"regApiId",2},{"regApi","RegQueryValueExW"},{"keyCategory","time_zone_information"},{"keyPath","HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"},{"valueName","TimeZoneKeyName"},{"callerModule",rev8::unresolvedCaller("ADDRESS_NOT_IN_OBSERVED_MODULES")},{"processEvidenceId",rootRec["processEvidenceId"]},{"evidenceId",""}};
 rev["evidenceId"]=rev8::registryEvidence(b,rev)["id"];b["registryEvents"].push_back(rev);
 b["registryLoss"]={{"produced",1},{"consumed",1},{"retained",1},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
 b["registryFindings"]["requested"]=true;

 Result res{basic,0};
 rev8::projectReport(res,{rev8::Request::Entry::run},std::move(b),true);
 CHECK(res.exitCode==0);
 CHECK_NOTHROW(rev8::validateReport(res.report));
 CHECK(res.report["capabilityResults"][9]["status"]=="COMPLETE");
 CHECK(res.report["capabilityResults"][9]["evidenceProduced"]==1);
 CHECK(res.report["behavioralObservation"]["registryFindings"]["status"]=="observed");
 // Non-whitelisted keyPath MUST be rejected by Rev8 validator
 {auto bad=res.report;bad["behavioralObservation"]["registryEvents"][0]["keyPath"]="HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";CHECK_THROWS(rev8::validateReport(bad));}
 // Historical rev6 report passes rev8::validateAnyReport
 CHECK_NOTHROW(rev8::validateAnyReport(seed));
 // Unknown revision rejected
 {auto bad=res.report;bad["schemaRevision"]=99;CHECK_THROWS(rev8::validateAnyReport(bad));}
}
