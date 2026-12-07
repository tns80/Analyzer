#include "core.h"
#include <map>
#include <set>
#include <algorithm>
namespace analyzer {
static Json uniqueIds(Json ids){std::sort(ids.begin(),ids.end());ids.erase(std::unique(ids.begin(),ids.end()),ids.end());return ids;}
static const char* level(int points){return points>=80?"high":points>=60?"medium":points>=30?"low":"unknown";}
struct RuleHit {std::string id,group;int raw,effective;Json ids;};
void applyRules(Json& r){
 std::map<std::string,std::string> imports,files;std::string clr;
 for(const auto& e:r["evidence"]){
  if(e["key"]=="import_dll"||e["key"]=="delay_import_dll")imports[e["value"]["dll"].get<std::string>()]=e["id"];
  if(e["key"]=="clr_header")clr=e["id"];
  if(e["method"]=="directory_metadata"&&e["value"]["state"]=="present_file"&&!e["value"]["fileSize"].is_null()&&e["value"]["fileSize"].get<uint64_t>()>0)files[lower(e["artifact"].get<std::string>())]=e["id"];
 }
 auto get=[&](const auto& index,std::initializer_list<std::string> names){Json ids=Json::array();for(const auto& name:names){auto it=index.find(lower(name));if(it!=index.end())ids.push_back(it->second);}return uniqueIds(ids);};
 auto combine=[](Json a,const Json& b){for(auto id:b)a.push_back(id);return uniqueIds(a);};
 auto fi=[&](std::initializer_list<std::string> names){return get(files,names);};
 auto im=[&](std::initializer_list<std::string> names){return get(imports,names);};
 std::map<std::string,std::vector<RuleHit>> hits;
 auto hit=[&](const std::string& type,const std::string& id,const std::string& group,int points,Json ids){if(points>0&&!ids.empty())hits[type].push_back({id,group,points,points,uniqueIds(ids)});};
 auto pak=fi({"resources.pak","chrome_100_percent.pak","chrome_200_percent.pak"});
 auto snap=fi({"snapshot_blob.bin","v8_context_snapshot.bin"});auto icu=fi({"icudtl.dat"});
 auto chromiumImport=im({"chrome_elf.dll","libcef.dll"}),qtImport=im({"Qt5Core.dll","Qt6Core.dll"});
 auto dotnetImport=im({"coreclr.dll","hostfxr.dll","hostpolicy.dll","mscoree.dll"}),javaImport=im({"jvm.dll"}),electronImport=im({"chrome_elf.dll"});
 hit("chromium","C01","target",55,chromiumImport);
 hit("chromium","C02","core_file",15,fi({"chrome_elf.dll","libcef.dll"}));
 hit("chromium","C03","resources",(icu.empty()?0:10)+(pak.empty()?0:5)+(snap.empty()?0:5),combine(combine(icu,pak),snap));
 auto packaging=fi({"resources/app.asar","resources/app/package.json"});
 if(!packaging.empty()){
  hit("electron","E01","target",40,electronImport);hit("electron","E02","packaging",35,packaging);
  if(!icu.empty()&&(!pak.empty()||!snap.empty()))hit("electron","E03","support",10,combine(icu,combine(pak,snap)));
 }
 hit("qt","Q01","target",55,qtImport);hit("qt","Q02","core_file",15,fi({"Qt5Core.dll","Qt6Core.dll"}));
 hit("qt","Q03","support",15,fi({"Qt5Gui.dll","Qt6Gui.dll","Qt5Widgets.dll","Qt6Widgets.dll","platforms/qwindows.dll"}));
 if(!clr.empty())hit("dotnet","N01","clr",95,Json::array({clr}));
 hit("dotnet","N02","target",55,dotnetImport);
 std::string stem=r["application"]["name"].is_null()?"":utf8(fs::path(wide(r["application"]["name"].get<std::string>())).stem().wstring());
 auto side=fi({stem+".runtimeconfig.json",stem+".deps.json"});
 hit("dotnet","N03","sidecar",side.size()==2?55:20,side);hit("dotnet","N04","runtime_files",15,fi({"coreclr.dll","hostfxr.dll","hostpolicy.dll"}));
 hit("java","J01","target",55,javaImport);Json bundled=Json::array();
 for(std::string branch:{"jre","runtime"}){
  auto jvm=fi({branch+"/bin/server/jvm.dll"}),java=fi({branch+"/bin/java.dll"}),exe=fi({branch+"/bin/java.exe",branch+"/bin/javaw.exe"});
  if(!jvm.empty()&&!java.empty()&&!exe.empty())bundled=combine(bundled,combine(combine(jvm,java),exe));
 }
 if(!bundled.empty())hit("java","J02","bundled_runtime",60,bundled);
 else {auto jvm=fi({"jvm.dll"}),java=fi({"java.dll"});if(!jvm.empty())hit("java","J03","loose_runtime",java.empty()?20:30,combine(jvm,java));}
 Json candidates=Json::array();std::map<std::string,Json> byType;
 for(auto& [type,rows]:hits){
  bool anchor=type=="chromium"?!chromiumImport.empty():type=="electron"?!electronImport.empty():type=="qt"?!qtImport.empty():type=="dotnet"?(!clr.empty()||!dotnetImport.empty()):!javaImport.empty();
  int sum=0;
  if(type=="dotnet"){
   int clrPoints=0,other=0;for(auto& h:rows)if(h.id=="N01")clrPoints=h.raw;else other+=h.raw;
   const bool useClr=clrPoints>=other;
   for(auto& h:rows)if((h.id=="N01")!=useClr)h.effective=0;
  }
  int remaining=anchor?95:79;
  Json ids=Json::array(),breakdown=Json::array();
  // Deterministic rule-ID order assigns cap reductions after max-branch selection.
  for(auto& h:rows){
   h.effective=std::min(h.effective,remaining);remaining-=h.effective;sum+=h.effective;
   if(h.effective)ids=combine(ids,h.ids);
   breakdown.push_back({{"ruleId",h.id},{"group",h.group},{"rawPoints",h.raw},{"effectivePoints",h.effective},{"evidenceIds",h.ids}});
  }
  if(sum){
   Json c={{"type",type},{"confidence",sum/100.0},{"confidenceLevel",level(sum)},{"evidenceIds",ids},{"scoreBreakdown",breakdown}};
   candidates.push_back(c);byType[type]=c;
  }
 }
 auto& fw=r["framework"];fw["candidates"]=candidates;Json components=Json::array(),ids=Json::array();int minScore=100;
 bool electronSelected=byType.contains("electron")&&byType["electron"]["confidence"].get<double>()>=.60;
 for(const auto& [type,c]:byType){
  if(type=="chromium"&&electronSelected)continue;
  int points=static_cast<int>(c["confidence"].get<double>()*100+0.5);
  if(points>=60){components.push_back(type);ids=combine(ids,c["evidenceIds"]);minScore=std::min(minScore,points);}
 }
 fw["components"]=components;fw["evidenceIds"]=ids;fw["confidence"]=components.empty()?0.0:minScore/100.0;
 fw["confidenceLevel"]=components.empty()?"unknown":level(minScore);
 fw["type"]=components.empty()?Json("unknown"):components.size()==1?components[0]:Json("mixed");
 auto possible=[&](const char* source,Json evidenceIds){if(!evidenceIds.empty()){r["timezoneSources"][source]="possible";r["timezoneSourceEvidence"][source]=uniqueIds(evidenceIds);}};
 Json icuImport=Json::array();
 for(const auto& [dll,evId]:imports){
  if(dll=="icu.dll"||dll.rfind("icuuc",0)==0||dll.rfind("icuin",0)==0||dll.rfind("icudt",0)==0)icuImport.push_back(evId);
 }
 Json icuIds=combine(icu,icuImport);
 for(const char* type:{"electron","chromium"})if(byType.contains(type)&&byType[type]["confidence"].get<double>()>=.60)icuIds=combine(icuIds,byType[type]["evidenceIds"]);
 possible("icu",icuIds);
 if(electronSelected)possible("node",byType["electron"]["evidenceIds"]);
 if(byType.contains("java")&&byType["java"]["confidence"].get<double>()>=.60)possible("java",byType["java"]["evidenceIds"]);
}
}
