#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_api_hooks.h"
#include "rev7_contract.h"
#include <fstream>
#include <algorithm>
#include <memory>
using namespace analyzer;
using namespace analyzer::m1;
namespace {
constexpr DWORD sentinel=0x13579bdf;
Shared* activeShared=nullptr;
BOOL conversionReturn=0;
void WINAPI stubLocal(LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(11);}
DWORD WINAPI stubZone(LPTIME_ZONE_INFORMATION){CHECK(GetLastError()==sentinel);SetLastError(12);return 0x10203040;}
DWORD WINAPI stubDynamic(PDYNAMIC_TIME_ZONE_INFORMATION){CHECK(GetLastError()==sentinel);SetLastError(13);return 0xfedcba98;}
BOOL WINAPI stubConversion(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(14);return conversionReturn;}
BOOL WINAPI stubYear(USHORT,PDYNAMIC_TIME_ZONE_INFORMATION,LPTIME_ZONE_INFORMATION){CHECK(GetLastError()==sentinel);SetLastError(15);return conversionReturn;}
BOOL WINAPI stubConversionEx(const DYNAMIC_TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(16);return conversionReturn;}
BOOL WINAPI stubReverse(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(17);return conversionReturn;}
BOOL WINAPI stubReverseEx(const DYNAMIC_TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(18);return conversionReturn;}
BOOL WINAPI stubFtToLocal(const FILETIME*,LPFILETIME){CHECK(GetLastError()==sentinel);SetLastError(19);return conversionReturn;}
BOOL WINAPI stubLocalToFt(const FILETIME*,LPFILETIME){CHECK(GetLastError()==sentinel);SetLastError(20);return conversionReturn;}
BOOL WINAPI stubNestedOuter(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){
 CHECK(GetLastError()==sentinel);
 // Simulate kernelbase internal call to GetTimeZoneInformationForYear: must be suppressed by HookDepthGuard.
 callGetTimeZoneInformationForYear(activeShared,stubYear,2026,nullptr,nullptr,0x7ff999999999ULL);
 SetLastError(21);return TRUE;
}
}
TEST_CASE("B02 fixed ten entry paths preserve trampoline returns, LastError, and capture returnAddress without dereferencing caller pages"){
 CHECK(std::string(profileId)=="v10-win32-tz-4");CHECK(sizeof(Slot)==96);CHECK(mappingBytes==131072);CHECK(queueSlots==256);
 auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=GetCurrentProcessId();s->creation=123;s->window=1;
 void* page=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);REQUIRE(page);
 auto st=static_cast<LPSYSTEMTIME>(page);auto tzi=static_cast<LPTIME_ZONE_INFORMATION>(page);
 auto dtzi=static_cast<PDYNAMIC_TIME_ZONE_INFORMATION>(page);auto ft=static_cast<LPFILETIME>(page);
 constexpr std::uint64_t retBase=0x7ff700001000ULL;
 SetLastError(sentinel);callGetLocalTime(s.get(),stubLocal,st,retBase+0);CHECK(GetLastError()==11);
 SetLastError(sentinel);CHECK(callGetTimeZoneInformation(s.get(),stubZone,tzi,retBase+1)==0x10203040);CHECK(GetLastError()==12);
 SetLastError(sentinel);CHECK(callGetDynamicTimeZoneInformation(s.get(),stubDynamic,dtzi,retBase+2)==0xfedcba98);CHECK(GetLastError()==13);
 conversionReturn=TRUE;
 SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTime(s.get(),stubConversion,nullptr,st,st,retBase+3)==TRUE);CHECK(GetLastError()==14);
 conversionReturn=FALSE;
 SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTime(s.get(),stubConversion,tzi,st,st,retBase+4)==FALSE);CHECK(GetLastError()==14);
 conversionReturn=TRUE;
 SetLastError(sentinel);CHECK(callGetTimeZoneInformationForYear(s.get(),stubYear,2026,nullptr,tzi,retBase+5)==TRUE);CHECK(GetLastError()==15);
 SetLastError(sentinel);CHECK(callGetTimeZoneInformationForYear(s.get(),stubYear,2026,dtzi,tzi,retBase+6)==TRUE);CHECK(GetLastError()==15);
 SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTimeEx(s.get(),stubConversionEx,nullptr,st,st,retBase+7)==TRUE);CHECK(GetLastError()==16);
 SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTimeEx(s.get(),stubConversionEx,dtzi,st,st,retBase+8)==TRUE);CHECK(GetLastError()==16);
 SetLastError(sentinel);CHECK(callTzSpecificLocalTimeToSystemTime(s.get(),stubReverse,nullptr,st,st,retBase+9)==TRUE);CHECK(GetLastError()==17);
 SetLastError(sentinel);CHECK(callTzSpecificLocalTimeToSystemTime(s.get(),stubReverse,tzi,st,st,retBase+10)==TRUE);CHECK(GetLastError()==17);
 SetLastError(sentinel);CHECK(callTzSpecificLocalTimeToSystemTimeEx(s.get(),stubReverseEx,nullptr,st,st,retBase+11)==TRUE);CHECK(GetLastError()==18);
 SetLastError(sentinel);CHECK(callTzSpecificLocalTimeToSystemTimeEx(s.get(),stubReverseEx,dtzi,st,st,retBase+12)==TRUE);CHECK(GetLastError()==18);
 SetLastError(sentinel);CHECK(callFileTimeToLocalFileTime(s.get(),stubFtToLocal,ft,ft,retBase+13)==TRUE);CHECK(GetLastError()==19);
 SetLastError(sentinel);CHECK(callLocalFileTimeToFileTime(s.get(),stubLocalToFt,ft,ft,retBase+14)==TRUE);CHECK(GetLastError()==20);
 CHECK(s->count==15);CHECK(read64(&s->produced)==15);CHECK(read64(&s->droppedKnown)==0);CHECK(read32(&s->inflight)==0);
 const DWORD ids[]={0,1,2,3,3,4,4,5,5,6,6,7,7,8,9};
 const BYTE args[]={0,0,0,1,2,1,2,1,2,1,2,1,2,0,0};
 for(unsigned i=0;i<15;++i){
  CHECK(s->slots[i].api==ids[i]);CHECK(s->slots[i].argument==args[i]);CHECK(s->slots[i].sequence==i+1);
  CHECK(s->slots[i].flags==slotFlagReturnAddress);CHECK(s->slots[i].returnAddress==retBase+i);
  CHECK(validSlot(s->slots[i],*s,i,1));
 }
 auto bad=s->slots[4];bad.api=13;CHECK_FALSE(validSlot(bad,*s,4,1));
 bad=s->slots[4];bad.argument=0;CHECK_FALSE(validSlot(bad,*s,4,1));
 bad=s->slots[0];bad.argument=2;CHECK_FALSE(validSlot(bad,*s,0,1));
 CHECK(VirtualFree(page,0,MEM_RELEASE));
}
TEST_CASE("B03 nested Win32 calls inside trampoline are suppressed by thread-local HookDepthGuard"){
 auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=GetCurrentProcessId();s->creation=123;s->window=1;
 activeShared=s.get();
 SetLastError(sentinel);
 CHECK(callSystemTimeToTzSpecificLocalTime(s.get(),stubNestedOuter,nullptr,nullptr,nullptr,0x7ff70000aaaaULL)==TRUE);
 CHECK(GetLastError()==21);
 CHECK(g_hookDepth==0);
 CHECK(s->count==1);CHECK(read64(&s->produced)==1);
 CHECK(s->slots[0].api==3);CHECK(s->slots[0].returnAddress==0x7ff70000aaaaULL);
 activeShared=nullptr;
}
namespace {
Json offlineBasic(){std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json r;f>>r;
 r["evidence"].erase(std::remove_if(r["evidence"].begin(),r["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),r["evidence"].end());return r;}
Json firstModuleCaller(const Json& basic){
 const auto& m=basic.at("runtimeObservation").at("modules").at(0);
 return {{"status","resolved"},{"name",m.at("name")},{"path",m.at("path")},{"moduleEvidenceId",m.at("evidenceId")},{"reason",nullptr}};
}
Json offlineRev7Observation(const Json& basic,bool startupCovered=false,const char* closeReason="duration_elapsed"){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json seed;f>>seed;auto oldB=seed.at("behavioralObservation");
 auto b=rev7::emptyObservation("complete");
 b["session"]="behavior:"+std::string(32,'a');
 b["backend"]=rev7::backendDescriptor(std::string(64,'b'),std::string(64,'c'));
 b["process"]=oldB.at("process");
 b["process"]["processEvidenceId"]=rev7::processEvidence(b)["id"];
 b["window"]={{"id",b["session"].get<std::string>()+":window:1"},{"ready",true},{"gate","closed"},{"openedQpc","100"},{"closedQpc","500"},{"inflight",0},{"quiescence","confirmed"},{"drain","confirmed"},{"counterConsistency",true},{"integrity","complete"},{"startupCovered",startupCovered},{"closeReason",closeReason}};
 b["cleanup"]={{"status","confirmed"},{"targetExited",true},{"resourcesReleased",true},{"jobObjectBound",true}};
 auto resolved=firstModuleCaller(basic);
 auto unresolved=rev7::unresolvedCaller("ADDRESS_NOT_IN_OBSERVED_MODULES");
 const unsigned ids[]={0,1,2,3,3,4,4,5,5,6,6,7,7,8,9};
 const char* args[]={"not_applicable","not_applicable","not_applicable","null","non_null","null","non_null","null","non_null","null","non_null","null","non_null","not_applicable","not_applicable"};
 for(unsigned i=0;i<15;++i){
  const auto& p=b["process"];
  Json e={{"eventId",b["session"].get<std::string>()+":event:"+std::to_string(i+1)},{"sessionId",b["session"]},{"windowId",b["window"]["id"]},{"backendDescriptorId",b["backend"]["id"]},{"processId",p["processId"]},{"pid",p["pid"]},{"creationTimeTicks",p["creationTimeTicks"]},{"architecture","x64"},{"tid",42},{"sequence",i+1},{"qpcTicks",std::to_string(150+i)},{"receivedAt","2026-10-07T00:00:00.000Z"},{"apiId",ids[i]},{"api",rev7::apis[ids[i]]},{"timezoneArgument",args[i]},{"timezoneContext",std::string(args[i])=="non_null"?"explicit_argument":"system_default_requested"},{"callerModule",i%2==0?resolved:unresolved},{"processEvidenceId",p["processEvidenceId"]},{"evidenceId",""}};
  e["evidenceId"]=rev7::apiEvidence(b,e)["id"];b["events"].push_back(e);
 }
 b["loss"]={{"produced",15},{"consumed",15},{"retained",15},{"droppedKnown",0},{"queueLoss",0},{"contentionLoss",0},{"discardedKnown",0},{"lossUnknown",false}};
 return b;
}
Result model(const Json& basic,Json b){Result result{basic,0};rev7::projectReport(result,{rev7::Request::Entry::run},std::move(b),true);return result;}
void resign(Json& r,unsigned index){auto& e=r["behavioralObservation"]["events"][index];auto old=e["evidenceId"];auto fact=rev7::apiEvidence(r["behavioralObservation"],e);e["evidenceId"]=fact["id"];
 for(auto& f:r["evidence"])if(f["id"]==old)f=fact;
 for(auto& f:r["behavioralObservation"]["findings"])for(auto& id:f["evidenceIds"])if(id==old)id=e["evidenceId"];
}
}
TEST_CASE("B10 Revision7 10-API contract, callerModule evidence linkage, startupCovered, user_stop, and rev6 compatibility"){
 auto basic=offlineBasic();
 auto r=model(basic,offlineRev7Observation(basic,false,"duration_elapsed"));
 CHECK_NOTHROW(rev7::validateReport(r.report));CHECK(r.exitCode==0);CHECK(r.report["behavioralObservation"]["events"].size()==15);
 CHECK(r.report["capabilityResults"][8]["limitations"]==Json::array({"ROOT_ONLY","STARTUP_NOT_COVERED","NON_ADVERSARIAL_TARGET"}));

 // Startup covered switches limitation truthfully
 auto startupR=model(basic,offlineRev7Observation(basic,true,"user_stop"));
 CHECK_NOTHROW(rev7::validateReport(startupR.report));CHECK(startupR.exitCode==0);
 CHECK(startupR.report["capabilityResults"][8]["limitations"]==Json::array({"ROOT_ONLY","LOADER_PRE_ATTACH_NOT_COVERED","NON_ADVERSARIAL_TARGET"}));

 // Reject raw pointer leaks & closed object mutations
 for(const char* field:{"returnAddress","pointerAddress","TIME_ZONE_INFORMATION","SYSTEMTIME","Bias","returnValue"}){
  auto bad=r.report;bad["behavioralObservation"]["events"][0][field]=1;CHECK_THROWS_WITH(rev7::validateReport(bad),"Closed revision7 fields");
 }
 // Reject invalid callerModule reference
 {auto bad=r.report;bad["behavioralObservation"]["events"][0]["callerModule"]["moduleEvidenceId"]="r:"+std::string(64,'0');resign(bad,0);CHECK_THROWS_WITH(rev7::validateReport(bad),"Caller module Evidence reference");}
 // Reject mismatched callerModule name vs referenced runtime evidence
 {auto bad=r.report;bad["behavioralObservation"]["events"][0]["callerModule"]["name"]="spoofed.dll";resign(bad,0);CHECK_THROWS_WITH(rev7::validateReport(bad),"Caller module Evidence consistency");}
 // Reject complete integrity on cancelled or event_limit_reached closeReason
 for(const char* badReason:{"cancelled","event_limit_reached","failed"}){
  auto bad=r.report;bad["behavioralObservation"]["window"]["closeReason"]=badReason;CHECK_THROWS(rev7::validateReport(bad));
 }
 // Historical rev6 report still passes rev7::validateAnyReport
 std::ifstream orig(ANALYZER_WPC_READONLY_BASIS);Json rev6Report;orig>>rev6Report;
 CHECK(rev6Report["schemaRevision"]==6);
 CHECK_NOTHROW(rev7::validateAnyReport(rev6Report));
 // Unknown revision rejected
 {auto bad=r.report;bad["schemaRevision"]=8;CHECK_THROWS(rev7::validateAnyReport(bad));}
}
