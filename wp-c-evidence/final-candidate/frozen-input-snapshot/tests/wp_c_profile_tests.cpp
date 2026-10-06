#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_api_hooks.h"
#include "rev6_contract.h"
#include <fstream>
#include <algorithm>
#include <memory>
using namespace analyzer;
using namespace analyzer::m1;
namespace {
constexpr DWORD sentinel=0x13579bdf;
BOOL conversionReturn=0;
void WINAPI stubLocal(LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(11);}
DWORD WINAPI stubZone(LPTIME_ZONE_INFORMATION){CHECK(GetLastError()==sentinel);SetLastError(12);return 0x10203040;}
DWORD WINAPI stubDynamic(PDYNAMIC_TIME_ZONE_INFORMATION){CHECK(GetLastError()==sentinel);SetLastError(13);return 0xfedcba98;}
BOOL WINAPI stubConversion(const TIME_ZONE_INFORMATION*,const SYSTEMTIME*,LPSYSTEMTIME){CHECK(GetLastError()==sentinel);SetLastError(14);return conversionReturn;}
}
TEST_CASE("fixed four entry paths preserve trampoline returns and LastError without dereferencing caller pages"){
 CHECK(std::string(profileId)=="v04-win32-tz-1");CHECK(sizeof(Slot)==96);CHECK(mappingBytes==65536);CHECK(queueSlots==256);
 auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=GetCurrentProcessId();s->creation=123;s->window=1;
 void* page=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);REQUIRE(page);
 auto output=static_cast<LPSYSTEMTIME>(page);auto timezone=static_cast<const TIME_ZONE_INFORMATION*>(page);
 SetLastError(sentinel);callGetLocalTime(s.get(),stubLocal,output);CHECK(GetLastError()==11);
 SetLastError(sentinel);CHECK(callGetTimeZoneInformation(s.get(),stubZone,static_cast<LPTIME_ZONE_INFORMATION>(page))==0x10203040);CHECK(GetLastError()==12);
 SetLastError(sentinel);CHECK(callGetDynamicTimeZoneInformation(s.get(),stubDynamic,static_cast<PDYNAMIC_TIME_ZONE_INFORMATION>(page))==0xfedcba98);CHECK(GetLastError()==13);
 conversionReturn=0x123456;SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTime(s.get(),stubConversion,nullptr,output,output)==0x123456);CHECK(GetLastError()==14);
 conversionReturn=FALSE;SetLastError(sentinel);CHECK(callSystemTimeToTzSpecificLocalTime(s.get(),stubConversion,timezone,output,output)==FALSE);CHECK(GetLastError()==14);
 CHECK(s->count==5);CHECK(read64(&s->produced)==5);CHECK(read64(&s->droppedKnown)==0);CHECK(read32(&s->inflight)==0);
 const DWORD ids[]={0,1,2,3,3};const BYTE args[]={0,0,0,1,2};
 for(unsigned i=0;i<5;++i){CHECK(s->slots[i].api==ids[i]);CHECK(s->slots[i].reserved[0]==args[i]);CHECK(s->slots[i].sequence==i+1);CHECK(validSlot(s->slots[i],*s,i,1));
  for(unsigned n=1;n<32;++n)CHECK(s->slots[i].reserved[n]==0);
 }
 auto bad=s->slots[4];bad.api=4;CHECK_FALSE(validSlot(bad,*s,4,1));bad=s->slots[4];bad.reserved[0]=0;CHECK_FALSE(validSlot(bad,*s,4,1));bad=s->slots[0];bad.reserved[0]=2;CHECK_FALSE(validSlot(bad,*s,0,1));
 CHECK(VirtualFree(page,0,MEM_RELEASE));
}
namespace {
Json offlineBasic(){std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json r;f>>r;
 r["evidence"].erase(std::remove_if(r["evidence"].begin(),r["evidence"].end(),[](const Json& e){return e.value("source","")=="trace";}),r["evidence"].end());return r;}
Json offlineObservation(){
 std::ifstream f(ANALYZER_WPC_READONLY_BASIS);Json seed;f>>seed;auto b=seed.at("behavioralObservation");
 b["profile"]=rev6::emptyObservation().at("profile");b["session"]="behavior:"+std::string(32,'a');b["backend"]=rev6::backendDescriptor(std::string(64,'b'),std::string(64,'c'));
 b["window"]["id"]=b["session"].get<std::string>()+":window:1";b["process"]["processEvidenceId"]=rev6::processEvidence(b)["id"];
 auto templateEvent=b["events"][0];b["events"]=Json::array();const unsigned ids[]={0,1,2,3,3};
 for(unsigned i=0;i<5;++i){auto e=templateEvent;e["sequence"]=i+1;e["apiId"]=ids[i];e["api"]=rev6::apis[ids[i]];e["timezoneArgument"]=i==3?"null":i==4?"non_null":"not_applicable";e["timezoneContext"]=i==4?"explicit_argument":"system_default_requested";
  e["sessionId"]=b["session"];e["eventId"]=b["session"].get<std::string>()+":event:"+std::to_string(i+1);e["windowId"]=b["window"]["id"];e["backendDescriptorId"]=b["backend"]["id"];e["processEvidenceId"]=b["process"]["processEvidenceId"];e["evidenceId"]=rev6::apiEvidence(b,e)["id"];b["events"].push_back(e);
 }
 b["loss"]["produced"]=b["loss"]["consumed"]=b["loss"]["retained"]=5;return b;
}
Result model(Json b){Result result{offlineBasic(),0};rev6::projectReport(result,{rev6::Request::Entry::run},b,true);return result;}
void resign(Json& r,unsigned index){auto& e=r["behavioralObservation"]["events"][index];auto old=e["evidenceId"];auto fact=rev6::apiEvidence(r["behavioralObservation"],e);e["evidenceId"]=fact["id"];
 for(auto& f:r["evidence"])if(f["id"]==old)f=fact;
 for(auto& f:r["behavioralObservation"]["findings"])for(auto& id:f["evidenceIds"])if(id==old)id=e["evidenceId"];
}
}
TEST_CASE("OFFLINE fixed final profile valid models and finite malformed/context/pointer rejection"){
 auto r=model(offlineObservation());CHECK_NOTHROW(rev6::validateReport(r.report));CHECK(r.exitCode==0);CHECK(r.report["behavioralObservation"]["events"].size()==5);
 auto bad=r.report;bad["behavioralObservation"]["profile"]["apis"].push_back("SetLocalTime");CHECK_THROWS_WITH(rev6::validateReport(bad),"Fixed API list");
 bad=r.report;bad["behavioralObservation"]["events"][1]["api"]="GetLocalTime";resign(bad,1);CHECK_THROWS_WITH(rev6::validateReport(bad),"API profile binding");
 bad=r.report;bad["behavioralObservation"]["events"][0]["apiId"]=4;resign(bad,0);CHECK_THROWS_WITH(rev6::validateReport(bad),"Integer bound");
 for(unsigned index:{3u,4u}){bad=r.report;bad["behavioralObservation"]["events"][index]["timezoneContext"]=index==3?"explicit_argument":"system_default_requested";resign(bad,index);CHECK_THROWS_WITH(rev6::validateReport(bad),"Nullness-only context");}
 for(const char* field:{"pointerAddress","TIME_ZONE_INFORMATION","SYSTEMTIME","Bias","returnValue"}){bad=r.report;bad["behavioralObservation"]["events"][4][field]=1;CHECK_THROWS_WITH(rev6::validateReport(bad),"Closed revision6 fields");}
}
TEST_CASE("OFFLINE incomplete final-profile positive prefix is retained and missing APIs remain unknown"){
 auto b=offlineObservation();b["events"].erase(b["events"].begin()+2,b["events"].end());auto ids=b["events"];
 b["loss"]["produced"]=b["loss"]["consumed"]=b["loss"]["retained"]=2;b["status"]="partial";b["window"]["integrity"]="incomplete";b["window"]["quiescence"]="unconfirmed";b["window"]["drain"]="unconfirmed";b["cleanup"]={{"status","unconfirmed"},{"targetExited",false},{"resourcesReleased",false}};
 auto r=model(b);CHECK(r.exitCode==8);CHECK(r.report["analysis"]["status"]=="partial");CHECK(r.report["behavioralObservation"]["events"]==ids);
 CHECK(r.report["behavioralObservation"]["findings"][0]["status"]=="observed");CHECK(r.report["behavioralObservation"]["findings"][1]["status"]=="observed");CHECK(r.report["behavioralObservation"]["findings"][2]["status"]=="unknown");CHECK(r.report["behavioralObservation"]["findings"][3]["status"]=="unknown");
 auto bad=r.report;bad["behavioralObservation"]["findings"][2]["status"]="not_observed_in_window";CHECK_THROWS(rev6::validateReport(bad));
}
