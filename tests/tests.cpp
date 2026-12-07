#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "core.h"
#include <fstream>
#include <set>
#include <cmath>
using namespace analyzer;
static void put16(std::vector<uint8_t>& b,size_t p,uint16_t n){b.at(p)=uint8_t(n);b.at(p+1)=uint8_t(n>>8);}
static void put32(std::vector<uint8_t>& b,size_t p,uint32_t n){for(int i=0;i<4;++i)b.at(p+i)=uint8_t(n>>(i*8));}
static std::vector<uint8_t> fixture(bool x64=true){
 std::vector<uint8_t>b(1024);put16(b,0,0x5a4d);put32(b,60,128);put32(b,128,0x4550);
 put16(b,132,x64?0x8664:0x14c);put16(b,134,1);put16(b,148,x64?240:224);put16(b,150,2);
 size_t o=152;put16(b,o,x64?0x20b:0x10b);put32(b,o+60,512);put32(b,o+(x64?108:92),16);
 size_t s=o+(x64?240:224);put32(b,s+8,512);put32(b,s+12,4096);put32(b,s+16,512);put32(b,s+20,512);return b;
}
struct Temp {
 fs::path p;
 Temp(){wchar_t temp[32768];GetTempPathW(32768,temp);p=fs::path(temp)/(L"analyzer-tests-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));fs::create_directories(p);}
 ~Temp(){std::error_code e;fs::remove_all(p,e);}
 fs::path save(const std::vector<uint8_t>& b,const std::wstring& name=L"样本 空格 é.exe"){auto f=p/name;std::ofstream o(f,std::ios::binary);o.write(reinterpret_cast<const char*>(b.data()),b.size());o.close();
  wchar_t module[32768]{};GetModuleFileNameW(nullptr,module,32768);auto archive=fs::path(module).parent_path().parent_path()/L"test-artifacts"/L"fixtures";fs::create_directories(archive);auto id=sha256(std::string(reinterpret_cast<const char*>(b.data()),b.size()));auto destination=archive/fs::path(id+".exe");if(!fs::exists(destination)){std::ofstream saved(destination,std::ios::binary);saved.write(reinterpret_cast<const char*>(b.data()),b.size());}return f;}
};

static void validateTypes(const Json& r){
 auto strings=[](const Json& o,std::initializer_list<const char*> keys,bool nullable=false){for(auto k:keys){REQUIRE(o.contains(k));CHECK((o[k].is_string()||(nullable&&o[k].is_null())));}};
 auto integers=[](const Json& o,std::initializer_list<const char*> keys,bool nullable=false){for(auto k:keys){REQUIRE(o.contains(k));CHECK((o[k].is_number_integer()||(nullable&&o[k].is_null())));}};
 strings(r,{"analyzerVersion","rulesetVersion"});integers(r,{"schemaVersion","schemaRevision"});
 for(auto k:{"application","capabilities","analysis","framework","processModel","timezoneSources","timezoneSourceEvidence","staticAnalysis"})CHECK(r[k].is_object());
 for(auto k:{"recommendedAdapters","evidence","diagnostics","limitations"})CHECK(r[k].is_array());
 strings(r["application"],{"requestedPath","architecture","runtimeArchitecture","identityStatus"});
 strings(r["application"],{"path","name","sha256","fileVersion","productName","companyName","lastWriteTime","metadataProvenance","metadataLanguage"},true);
 integers(r["application"],{"fileSize"},true);
 strings(r["analysis"],{"mode","status","startedAt"});integers(r["analysis"],{"durationMs"});CHECK(r["analysis"]["durationMs"].get<int64_t>()>=0);
 for(auto s:r["analysis"]["stageStatus"])CHECK((s=="complete"||s=="partial"||s=="failed"||s=="not_applicable"||s=="not_supported"||s=="not_run"));
 auto candidate=[&](const Json& c){strings(c,{"type","confidenceLevel"});CHECK(c["confidence"].is_number());CHECK(std::isfinite(c["confidence"].get<double>()));CHECK(c["confidence"].get<double>()>=0);CHECK(c["confidence"].get<double>()<=.95);CHECK(c["evidenceIds"].is_array());};
 candidate(r["framework"]);strings(r["framework"],{"scoreMeaning"});CHECK(r["framework"]["components"].is_array());CHECK(r["framework"]["candidates"].is_array());
 for(auto c:r["framework"]["candidates"]){candidate(c);CHECK(c["scoreBreakdown"].is_array());for(auto b:c["scoreBreakdown"]){strings(b,{"ruleId","group"});integers(b,{"rawPoints","effectivePoints"});CHECK(b["evidenceIds"].is_array());}}
 for(auto e:r["evidence"]){strings(e,{"id","source","category","key","detail","method","artifact","locator"});CHECK(e["confidence"].is_number());REQUIRE(e.contains("value"));}
 auto pe=r["staticAnalysis"]["pe"];integers(pe,{"machine","characteristics"},true);strings(pe,{"format","clrHeaderStatus"});CHECK((pe["isDll"].is_boolean()||pe["isDll"].is_null()));
 auto normal=r["staticAnalysis"]["imports"]["normal"];strings(normal,{"status"});CHECK(normal["modules"].is_array());
 for(auto m:normal["modules"]){strings(m,{"dll","originalDll"});CHECK(m["symbols"].is_array());for(auto s:m["symbols"]){strings(s,{"name"},true);integers(s,{"ordinal"},true);}}
 auto delay=r["staticAnalysis"]["imports"]["delay"];strings(delay,{"status"});CHECK((delay["directoryPresent"].is_boolean()||delay["directoryPresent"].is_null()));CHECK(delay["modules"].is_array());
 auto d=r["staticAnalysis"]["directory"];strings(d,{"root"},true);strings(d,{"strategy","status"});integers(d,{"plannedProbeCount","attemptedProbeCount"});CHECK(d["probes"].is_array());
 for(auto p:d["probes"]){strings(p,{"relativePath","state"});strings(p,{"lastWriteTime","reasonCode"},true);integers(p,{"fileSize"},true);}
 for(auto dgn:r["diagnostics"]){strings(dgn,{"code","severity","stage","message"});integers(dgn,{"nativeError"},true);}
 for(auto l:r["limitations"])CHECK(l.is_string());
}
static Result validatedAnalyze(const std::wstring& path){
 auto result=analyzer::analyze(path);const auto& r=result.report;validateTypes(r);
 for(const char* k:{"schemaVersion","schemaRevision","analyzerVersion","rulesetVersion","application","capabilities","analysis","framework","processModel","timezoneSources","timezoneSourceEvidence","recommendedAdapters","evidence","staticAnalysis","diagnostics","limitations"})CHECK(r.contains(k));
 CHECK(r["schemaVersion"]==1);CHECK(r["schemaRevision"]==3);CHECK(r["analyzerVersion"]=="0.3.0");CHECK(r["rulesetVersion"]=="0.1-r2");
 CHECK(r["capabilities"]==Json({{"staticAnalysis",true},{"runtimeAnalysis",true},{"apiTrace",true},{"registryTrace",false}}));
 CHECK(r["analysis"]["mode"]=="static");CHECK(r["analysis"]["durationMs"].is_number_integer());
 CHECK(r["application"]["runtimeArchitecture"]=="unknown");CHECK(r["processModel"]["type"]=="unknown");CHECK(r["recommendedAdapters"].empty());
 for(const char* k:{"requestedPath","path","name","sha256","fileVersion","productName","companyName","architecture","runtimeArchitecture","fileSize","lastWriteTime","identityStatus","metadataProvenance","metadataLanguage"})CHECK(r["application"].contains(k));
 for(const char* k:{"fileIdentity","peHeaders","imports","versionMetadata","directorySignatures"})CHECK(r["analysis"]["stageStatus"].contains(k));
 std::set<std::string> ids;
 for(auto e:r["evidence"]){
  for(auto k:{"id","source","category","key","value","confidence","detail","method","artifact","locator"})CHECK(e.contains(k));
  CHECK(e["source"]=="static");CHECK(e["confidence"]==1.0);CHECK(ids.insert(e["id"].get<std::string>()).second);
 }
 auto refs=[&](const Json& values){for(auto id:values)CHECK(ids.contains(id.get<std::string>()));};
 refs(r["framework"]["evidenceIds"]);
 for(auto c:r["framework"]["candidates"]){
  CHECK(std::isfinite(c["confidence"].get<double>()));CHECK(c["confidence"].get<double>()>0);CHECK(c["confidence"].get<double>()<=.95);refs(c["evidenceIds"]);
  for(auto row:c["scoreBreakdown"]){CHECK(row["effectivePoints"].get<int>()>=0);CHECK(row["rawPoints"].get<int>()>=row["effectivePoints"].get<int>());refs(row["evidenceIds"]);}
 }
 for(const auto& source:r["timezoneSources"].items()){
  CHECK((source.value()=="unknown"||source.value()=="possible"));refs(r["timezoneSourceEvidence"][source.key()]);
  if(source.value()=="possible")CHECK_FALSE(r["timezoneSourceEvidence"][source.key()].empty());
 }
 CHECK(r["timezoneSources"]["registry"]=="unknown");
 CHECK((r["staticAnalysis"]["imports"]["delay"]["status"]=="not_applicable"||r["staticAnalysis"]["imports"]["delay"]["status"]=="complete"||r["staticAnalysis"]["imports"]["delay"]["status"]=="partial"||r["staticAnalysis"]["imports"]["delay"]["status"]=="not_run"));
 for(auto m:r["staticAnalysis"]["imports"]["normal"]["modules"])for(auto s:m["symbols"])CHECK(s["name"].is_null()!=s["ordinal"].is_null());
 if(r["analysis"]["status"]=="failed"){CHECK(r["framework"]["type"]=="unknown");CHECK(r["framework"]["candidates"].empty());for(auto v:r["timezoneSources"])CHECK(v=="unknown");}
 CHECK(Json::parse(r.dump())==r);
 return result;
}

TEST_CASE("M1 missing directory text and malformed inputs") {
 Temp t;
 CHECK(validatedAnalyze((t.p/L"missing.exe").wstring()).exitCode==3);
 CHECK(validatedAnalyze(t.p.wstring()).exitCode==3);
 CHECK(validatedAnalyze(t.save(std::vector<uint8_t>(100,'X')).wstring()).exitCode==4);
 for(size_t n:{size_t(0),size_t(63),size_t(150),size_t(300)}){auto b=fixture();b.resize(n);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);}
}
TEST_CASE("M1 x86 x64 Unicode hash stability and truthful intermediate report") {
 Temp t;for(bool x64:{false,true}){
  auto p=t.save(fixture(x64));auto a=validatedAnalyze(p.wstring()),b=validatedAnalyze(p.wstring());
  CHECK(a.exitCode==0);CHECK(a.report["application"]["architecture"]==(x64?"x64":"x86"));
  CHECK(a.report["application"]["runtimeArchitecture"]=="unknown");
  CHECK(a.report["application"]["sha256"]==b.report["application"]["sha256"]);CHECK(a.report["application"]["sha256"]==validatedAnalyze(p.wstring()).report["application"]["sha256"]);
  CHECK(a.report["analysis"]["status"]=="complete");CHECK(a.report["framework"]["type"]=="unknown");
  CHECK(a.report["application"]["path"]==utf8(p.wstring()));
 }
 CHECK(sha256("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static std::vector<uint8_t> importFixture(bool x64=true,bool ordinal=false,bool fallback=false) {
 auto b=fixture(x64);b.resize(4096);
 size_t section=152+(x64?240:224),directory=152+(x64?112:96);
 put32(b,section+8,3584);put32(b,section+16,3584);
 put32(b,directory+8,4096);put32(b,directory+12,40);
 put32(b,512,fallback?0:4160);put32(b,512+12,4224);put32(b,512+16,4160);
 if(ordinal){put32(b,576,x64?17:0x80000011);if(x64)put32(b,580,0x80000000);}
 else put32(b,576,4288);
 std::string dll="KERNEL32.dll";std::copy(dll.begin(),dll.end(),b.begin()+640);
 std::string fn="GetLocalTime";std::copy(fn.begin(),fn.end(),b.begin()+706);
 return b;
}
TEST_CASE("M2 normal x86 x64 imports and OriginalFirstThunk fallback") {
 Temp t;for(bool x64:{false,true})for(bool fallback:{false,true}){
  auto p=t.save(importFixture(x64,false,fallback));auto r=validatedAnalyze(p.wstring());
  REQUIRE(r.exitCode==0);auto modules=r.report["staticAnalysis"]["imports"]["normal"]["modules"];
  REQUIRE(modules.size()==1);CHECK(modules[0]["dll"]=="kernel32.dll");
  CHECK(modules[0]["symbols"][0]["name"]=="GetLocalTime");
  CHECK(r.report["timezoneSources"]["win32Api"]=="possible");
 }
}
TEST_CASE("M2 ordinal imports do not invent function names") {
 Temp t;for(bool x64:{false,true}){auto r=validatedAnalyze(t.save(importFixture(x64,true)).wstring());
 REQUIRE(r.exitCode==0);auto m=r.report["staticAnalysis"]["imports"]["normal"]["modules"];
 REQUIRE(m.size()==1);CHECK(m[0]["symbols"][0]["name"].is_null());CHECK(m[0]["symbols"][0]["ordinal"]==17);
 CHECK(r.report["timezoneSources"]["win32Api"]=="unknown");}
}
TEST_CASE("M2 invalid import RVA and CLR boundary") {
 Temp t;auto b=importFixture();put32(b,576,0x90000000);
 CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);
 b=fixture();size_t d=152+112;put32(b,d+14*8,4096);put32(b,d+14*8+4,72);
 auto r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["staticAnalysis"]["pe"]["clrHeaderStatus"]=="invalid");
 CHECK(r.report["analysis"]["status"]=="partial");
 b=fixture();put32(b,d+13*8,4096);put32(b,d+13*8+4,32);
 r=validatedAnalyze(t.save(b).wstring());CHECK(r.report["staticAnalysis"]["imports"]["delay"]["directoryPresent"]==true);
 CHECK(r.report["timezoneSources"]["win32Api"]=="unknown");
}

TEST_CASE("M2 architecture mapping and PE boundary corpus") {
 Temp t;
 for(auto [machine,name]:std::array<std::pair<uint32_t,const char*>,4>{{{0xaa64,"arm64"},{0xa641,"arm64ec"},{0xa64e,"arm64x"},{0x7777,"unknown"}}}){
 auto b=fixture();put16(b,132,static_cast<uint16_t>(machine));auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);CHECK(r.report["application"]["architecture"]==name);}
 for(size_t cut=0;cut<432;++cut){auto b=fixture();b.resize(cut);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);}
 for(auto [off,val]:std::array<std::pair<size_t,uint32_t>,5>{{{60,0xfffffff0},{152+60,400},{152+108,1000},{392+12,0xfffffff0},{392+20,0xfffffff0}}}){
 auto b=fixture();put32(b,off,val);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);}
 auto b=fixture();put16(b,134,2);put32(b,432+8,512);put32(b,432+12,4096);put32(b,432+16,512);put32(b,432+20,512);
 CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);
 b=importFixture();put32(b,576,4096+3584);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);
}
TEST_CASE("M2 CLR structure and normal absence") {
 Temp t;auto b=fixture(false);size_t d=152+96;
 put32(b,d+14*8,4096);put32(b,d+14*8+4,72);put32(b,512,72);put32(b,520,4200);put32(b,524,32);put32(b,528,1);
 auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);
 CHECK(r.report["staticAnalysis"]["pe"]["clrHeaderStatus"]=="present");
 CHECK(r.report["application"]["architecture"]=="x86");CHECK(r.report["application"]["runtimeArchitecture"]=="unknown");
 r=validatedAnalyze(t.save(fixture()).wstring());CHECK(r.report["staticAnalysis"]["pe"]["clrHeaderStatus"]=="absent");
 CHECK(r.report["analysis"]["stageStatus"]["versionMetadata"]=="not_applicable");
 CHECK(r.report["application"]["fileVersion"].is_null());
}
TEST_CASE("M2 generic registry API and case-sensitive symbol matching") {
 Temp t;auto b=importFixture();
 std::fill(b.begin()+704,b.begin()+800,uint8_t(0));std::string fn="RegQueryValueExW";std::copy(fn.begin(),fn.end(),b.begin()+706);
 auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);CHECK(r.report["timezoneSources"]["registry"]=="unknown");
 bool found=false;for(auto e:r.report["evidence"])if(e["key"]=="generic_registry")found=true;CHECK(found);
 b=importFixture();b[706]='g';r=validatedAnalyze(t.save(b).wstring());CHECK(r.report["timezoneSources"]["win32Api"]=="unknown");
}
TEST_CASE("M2 bounded import string and descriptor budget") {
 Temp t;auto b=importFixture();b.resize(16384);put32(b,392+8,15872);put32(b,392+16,15872);
 std::fill(b.begin()+706,b.begin()+706+4097,'X');
 auto r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["imports"]=="partial");
 CHECK(r.report["diagnostics"][0]["code"]=="LIMIT_EXCEEDED");
 b=importFixture();put32(b,152+112+12,20);r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==4);
}
TEST_CASE("M2 genuine compiled native and version-resource fixtures") {
 wchar_t exe[32768]{};REQUIRE(GetModuleFileNameW(nullptr,exe,32768)>0);
 auto base=fs::path(exe).parent_path().parent_path().parent_path();
 for(auto arch:{L"fixtures-x64",L"fixtures-x86"}){
  auto folder=base/arch/L"Release";
  REQUIRE(fs::exists(folder/L"native_tz.exe"));
  auto r=validatedAnalyze((folder/L"native_tz.exe").wstring());REQUIRE(r.exitCode==0);
  CHECK(r.report["timezoneSources"]["win32Api"]=="possible");
  CHECK(r.report["application"]["architecture"]==(std::wstring(arch)==L"fixtures-x64"?"x64":"x86"));
  r=validatedAnalyze((folder/L"native_no_tz.exe").wstring());REQUIRE(r.exitCode==0);CHECK(r.report["timezoneSources"]["win32Api"]=="unknown");
  r=validatedAnalyze((folder/L"metadata.exe").wstring());REQUIRE(r.exitCode==0);
  CHECK(r.report["application"]["fileVersion"]=="9.8.7.6");
  CHECK(r.report["application"]["productName"]=="Analyzer controlled fixture");
  CHECK(r.report["application"]["companyName"]=="Local tests");
  CHECK(r.report["application"]["metadataLanguage"]=="040904b0");
  CHECK(r.report["application"]["metadataProvenance"]=="windows_version_api");
 }
}

TEST_CASE("M2 fixed version fallback and corrupt resource diagnostics") {
 wchar_t exe[32768]{};REQUIRE(GetModuleFileNameW(nullptr,exe,32768)>0);
 auto base=fs::path(exe).parent_path().parent_path().parent_path()/L"fixtures-x64"/L"Release";
 auto r=validatedAnalyze((base/L"fixed_metadata.exe").wstring());REQUIRE(r.exitCode==0);
 CHECK(r.report["application"]["fileVersion"]=="1.2.3.4");
 CHECK(r.report["application"]["productName"].is_null());
 CHECK(r.report["application"]["companyName"]=="Control\tQuote\"Slash\\");
 CHECK(summary(r.report).find('\t')==std::string::npos);
 std::ifstream in(base/L"metadata.exe",std::ios::binary);std::vector<uint8_t>b((std::istreambuf_iterator<char>(in)),{});
 auto at32=[&](size_t p){return uint32_t(b.at(p))|uint32_t(b.at(p+1))<<8|uint32_t(b.at(p+2))<<16|uint32_t(b.at(p+3))<<24;};
 auto nt=at32(60);put32(b,nt+24+112+16,0xffffff00);
 Temp t;r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["versionMetadata"]=="partial");
 CHECK(r.report["application"]["fileVersion"].is_null());
}

TEST_CASE("M3 fixed probes distinguish files directories zero and unrelated stem") {
 Temp t;auto input=t.save(fixture(),L"app.exe");
 for(auto rel:{L"Qt6Core.dll",L"resources/app.asar",L"app.runtimeconfig.json",L"other.deps.json",L"runtime/bin/server/jvm.dll"}){
  auto p=t.p/rel;fs::create_directories(p.parent_path());std::ofstream(p,std::ios::binary)<<"x";
 }
 std::ofstream(t.p/L"icudtl.dat");fs::create_directory(t.p/L"libcef.dll");
 auto r=validatedAnalyze(input.wstring());REQUIRE(r.exitCode==0);
 auto d=r.report["staticAnalysis"]["directory"];CHECK(d["strategy"]=="fixed_probes");CHECK(d["plannedProbeCount"]==38);CHECK(d["attemptedProbeCount"]==38);
 CHECK(d["status"]=="complete");bool empty=false,dir=false,other=false;
 for(auto p:d["probes"]){if(p["relativePath"]=="icudtl.dat"){empty=true;CHECK(p["fileSize"]==0);}
 if(p["relativePath"]=="libcef.dll"){dir=true;CHECK(p["state"]=="present_directory");}
 if(p["relativePath"]=="other.deps.json")other=true;}
 CHECK(empty);CHECK(dir);CHECK_FALSE(other);
}

static Json ruleInput(std::vector<std::string> imports,std::vector<std::string> files,bool clr=false){
 auto r=envelope(L"controlled-rule-fixture.exe");r["application"]["sha256"]=std::string(64,'a');r["application"]["name"]="app.exe";
 for(auto dll:imports)evidence(r,"pe_import","<target>","imports/"+lower(dll),"import","import_dll",{{"dll",lower(dll)},{"originalDll",dll}},"Synthetic rule fixture import fact");
 for(auto file:files)evidence(r,"directory_metadata",file,"probe/"+file,"metadata","companion_metadata",{{"state","present_file"},{"fileSize",1},{"lastWriteTime","2026-01-01T00:00:00.000Z"}},"Synthetic rule fixture metadata");
 if(clr)evidence(r,"pe_header","<target>","pe/clr","framework","clr_header",{{"size",72},{"flags",1}},"Synthetic rule fixture CLR fact");
 return r;
}
static double score(const Json& r,const std::string& type){for(auto c:r["framework"]["candidates"])if(c["type"]==type)return c["confidence"].get<double>();return 0;}
TEST_CASE("M4 independently frozen scoring examples") {
 struct Case{std::vector<std::string> imports,files;bool clr;std::string type,candidate;double expected;};
 std::vector<Case> cases={
 {{},{"icudtl.dat"},false,"unknown","chromium",.10},
 {{},{"chrome_elf.dll","icudtl.dat","resources.pak","snapshot_blob.bin"},false,"unknown","chromium",.35},
 {{"chrome_elf.dll"},{"resources/app.asar","icudtl.dat","resources.pak"},false,"electron","electron",.85},
 {{"Qt6Core.dll"},{"Qt6Core.dll","platforms/qwindows.dll"},false,"qt","qt",.85},
 {{},{},true,"dotnet","dotnet",.95},
 {{},{"app.runtimeconfig.json","app.deps.json","hostpolicy.dll"},false,"dotnet","dotnet",.70},
 {{},{"runtime/bin/server/jvm.dll","runtime/bin/java.dll","runtime/bin/java.exe"},false,"java","java",.60},
 {{"jvm.dll"},{"jvm.dll","java.dll"},false,"java","java",.85},
 {{"libcef.dll"},{"libcef.dll","icudtl.dat","resources.pak","snapshot_blob.bin"},true,"mixed","chromium",.90}
 };
 for(auto c:cases){auto r=ruleInput(c.imports,c.files,c.clr);applyRules(r);CHECK(r["framework"]["type"]==c.type);CHECK(score(r,c.candidate)==doctest::Approx(c.expected));}
}
TEST_CASE("M4 anti-false-positive mixed caps parent suppression") {
 auto r=ruleInput({"libcef.dll"},{"libcef.dll","icudtl.dat","resources.pak","chrome_100_percent.pak","chrome_200_percent.pak","snapshot_blob.bin","v8_context_snapshot.bin"});
 applyRules(r);CHECK(r["framework"]["type"]=="chromium");CHECK(score(r,"electron")==0);CHECK(score(r,"chromium")==doctest::Approx(.90));
 r=ruleInput({"Qt5Core.dll","Qt6Core.dll"},{"Qt5Core.dll","Qt6Core.dll","Qt5Gui.dll","Qt6Gui.dll","platforms/qwindows.dll"});
 applyRules(r);CHECK(score(r,"qt")==doctest::Approx(.85));
 r=ruleInput({"chrome_elf.dll","Qt6Core.dll"},{"resources/app.asar","icudtl.dat","resources.pak","Qt6Core.dll"});
 applyRules(r);CHECK(r["framework"]["type"]=="mixed");CHECK(r["framework"]["confidence"]==.70);CHECK(r["framework"]["components"]==Json::array({"electron","qt"}));
 r=ruleInput({},{"app.runtimeconfig.json","app.deps.json","hostpolicy.dll"},true);applyRules(r);CHECK(score(r,"dotnet")==.95);
 for(auto f:{"Qt6Core.dll","jvm.dll"}){r=ruleInput({},{f});applyRules(r);CHECK(r["framework"]["type"]=="unknown");CHECK(r["framework"]["confidence"]==0);}
}

TEST_CASE("M4 evidence references scores relocation and metadata change") {
 Temp t;auto p=t.save(importFixture(),L"app.exe");std::ofstream(t.p/L"icudtl.dat",std::ios::binary)<<"x";
 auto first=validatedAnalyze(p.wstring()).report,again=validatedAnalyze(p.wstring()).report;
 CHECK(first["evidence"]==again["evidence"]);CHECK(first["framework"]==again["framework"]);
 std::set<std::string> ids;for(const auto& e:first["evidence"])ids.insert(e["id"].get<std::string>());
 for(const auto& source:first["timezoneSourceEvidence"].items())for(const auto& id:source.value())CHECK(ids.contains(id.get<std::string>()));
 Temp moved;auto movedInput=moved.save(importFixture(),L"app.exe");
 fs::copy_file(t.p/L"icudtl.dat",moved.p/L"icudtl.dat");fs::last_write_time(moved.p/L"icudtl.dat",fs::last_write_time(t.p/L"icudtl.dat"));
 auto relocated=validatedAnalyze(movedInput.wstring()).report;
 CHECK(first["evidence"]==relocated["evidence"]);
 std::ofstream(moved.p/L"icudtl.dat",std::ios::app)<<"changed";
 auto changed=validatedAnalyze(movedInput.wstring()).report;
 CHECK(first["application"]["sha256"]==changed["application"]["sha256"]);
 CHECK(first["evidence"]!=changed["evidence"]);
 for(const auto& c:changed["framework"]["candidates"]){
 CHECK(c["confidence"].get<double>()>=0);CHECK(c["confidence"].get<double>()<=.95);
 int total=0;for(auto b:c["scoreBreakdown"])total+=b["effectivePoints"].get<int>();
 CHECK(c["confidence"].get<double>()==doctest::Approx(total/100.0));
 }
 CHECK(changed["timezoneSources"]["registry"]=="unknown");CHECK(changed["recommendedAdapters"].empty());
}
TEST_CASE("M4 empty file and directory signatures never score") {
 Temp t;auto p=t.save(fixture(),L"app.exe");
 for(const auto& rel:fixedPaths(L"app"))fs::create_directories((t.p/fs::path(wide(rel))).parent_path());
 for(const auto& rel:fixedPaths(L"app")){auto f=t.p/fs::path(wide(rel));if(!fs::exists(f))std::ofstream(f,std::ios::binary);}
 auto r=validatedAnalyze(p.wstring()).report;CHECK(r["framework"]["type"]=="unknown");CHECK(r["framework"]["candidates"].empty());
}

TEST_CASE("M5 safe export refuses existing input signatures and invalid parents") {
 Temp t;auto input=t.save(fixture(),L"app.exe");auto r=validatedAnalyze(input.wstring());auto bytes=r.report.dump()+"\n";
 exportReport((t.p/L"report.json").wstring(),r.report,bytes);
 std::ifstream in(t.p/L"report.json",std::ios::binary);std::string actual((std::istreambuf_iterator<char>(in)),{});CHECK(actual==bytes);
 for(auto path:{t.p/L"report.json",input,t.p/L"icudtl.dat",t.p/L"app.deps.json",t.p/L"missing"/L"report.json"}){
  try{exportReport(path.wstring(),r.report,bytes);FAIL("Unsafe output was accepted");}catch(const Error& e){CHECK(e.exitCode==6);}
 }
 CHECK_FALSE(fs::exists(t.p/L"icudtl.dat"));
}

#ifdef ANALYZER_TESTING
TEST_CASE("M5 output failure after partial write cleans temporary file") {
 Temp t;auto input=t.save(fixture(),L"app.exe");auto r=validatedAnalyze(input.wstring());
 testOutputFault(true);
 try{exportReport((t.p/L"failed.json").wstring(),r.report,r.report.dump());FAIL("Expected output fault");}
 catch(const Error& e){CHECK(e.exitCode==6);CHECK(e.code=="OUTPUT_WRITE");}
 testOutputFault(false);CHECK_FALSE(fs::exists(t.p/L"failed.json"));
 for(const auto& entry:fs::directory_iterator(t.p))CHECK(entry.path().extension()!=L".tmp");
}
#endif

TEST_CASE("M6 DLL input and file-size hard limit") {
 Temp t;auto b=fixture();put16(b,150,0x2002);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);
 auto p=t.p/L"large.exe";Handle h(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
 REQUIRE(h.h!=INVALID_HANDLE_VALUE);LARGE_INTEGER size{};size.QuadPart=1024LL*1024*1024+1;
 REQUIRE(SetFilePointerEx(h.h,size,nullptr,FILE_BEGIN));REQUIRE(SetEndOfFile(h.h));h=Handle();
 CHECK(validatedAnalyze(p.wstring()).exitCode==4);
}
TEST_CASE("M6 import duplicates and ordinal budget") {
 Temp t;auto b=importFixture();put32(b,152+112+12,60);
 std::copy_n(b.begin()+512,20,b.begin()+532);
 auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);
 CHECK(r.report["staticAnalysis"]["imports"]["normal"]["modules"].size()==1);
 CHECK(r.report["staticAnalysis"]["imports"]["normal"]["modules"][0]["symbols"].size()==1);
 b=importFixture();b.resize(300000);put32(b,392+8,299488);put32(b,392+16,299488);put32(b,512,8192);put32(b,528,8192);
 size_t start=8192-4096+512;
 for(size_t i=0;i<32769;++i){put32(b,start+i*8,static_cast<uint32_t>(i));put32(b,start+i*8+4,0x80000000);}
 r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["imports"]=="partial");
 CHECK(r.report["staticAnalysis"]["imports"]["normal"]["modules"][0]["symbols"].size()==32768);
}
TEST_CASE("M6 actual framework layout integration and directory impostors") {
 Temp t;auto b=importFixture();std::fill(b.begin()+640,b.begin()+704,uint8_t(0));
 std::string dll="chrome_elf.dll";std::copy(dll.begin(),dll.end(),b.begin()+640);
 auto p=t.save(b,L"app.exe");
 for(auto rel:{"resources/app.asar","icudtl.dat","resources.pak"}){
  auto f=t.p/fs::path(rel);fs::create_directories(f.parent_path());std::ofstream(f)<<"x";}
 auto r=validatedAnalyze(p.wstring());REQUIRE(r.exitCode==0);CHECK(r.report["framework"]["type"]=="electron");CHECK(r.report["framework"]["confidence"]==.85);
 CHECK(r.report["timezoneSources"]["icu"]=="possible");CHECK(r.report["timezoneSources"]["node"]=="possible");
 Temp d;auto q=d.save(fixture(),L"app.exe");
 for(auto rel:fixedPaths(L"app"))fs::create_directories(d.p/fs::path(wide(rel)));
 r=validatedAnalyze(q.wstring());REQUIRE(r.exitCode==0);CHECK(r.report["framework"]["candidates"].empty());
 for(int i=0;i<1000;++i)std::ofstream(d.p/("unrelated-"+std::to_string(i)))<<"x";
 r=validatedAnalyze(q.wstring());CHECK(r.report["staticAnalysis"]["directory"]["attemptedProbeCount"]==38);
}

TEST_CASE("M6 paired sidecars Java Qt and CLR plus Chromium integration") {
 struct Case{std::string dll;std::vector<std::string> files;std::string type;double expected;};
 std::vector<Case> cases={
 {"",{"app.runtimeconfig.json","app.deps.json","hostpolicy.dll"},"dotnet",.70},
 {"",{"other.runtimeconfig.json","other.deps.json"},"unknown",0},
 {"",{"runtime/bin/server/jvm.dll","runtime/bin/java.dll","runtime/bin/javaw.exe"},"java",.60},
 {"Qt6Core.dll",{"Qt6Core.dll","platforms/qwindows.dll"},"qt",.85},
 {"jvm.dll",{"jvm.dll","java.dll"},"java",.85}
 };
 for(auto c:cases){Temp t;auto b=c.dll.empty()?fixture():importFixture();
 if(!c.dll.empty()){std::fill(b.begin()+640,b.begin()+704,uint8_t(0));std::copy(c.dll.begin(),c.dll.end(),b.begin()+640);}
 auto p=t.save(b,L"app.exe");for(auto rel:c.files){auto f=t.p/fs::path(rel);fs::create_directories(f.parent_path());std::ofstream(f)<<"x";}
 auto r=validatedAnalyze(p.wstring());CHECK(r.report["framework"]["type"]==c.type);CHECK(r.report["framework"]["confidence"]==c.expected);}
 auto r=ruleInput({"libcef.dll","Qt6Core.dll"},{"libcef.dll","icudtl.dat","resources.pak","Qt6Core.dll"});
 applyRules(r);CHECK(r["framework"]["type"]=="mixed");CHECK(r["framework"]["confidence"]==.70);
}
TEST_CASE("M6 descriptor section and string budget boundaries") {
 Temp t;auto b=fixture();put16(b,134,97);CHECK(validatedAnalyze(t.save(b).wstring()).exitCode==4);
 b=importFixture();b.resize(65536);put32(b,392+8,65024);put32(b,392+16,65024);
 put32(b,152+112+12,20*1026);put32(b,512,0x9000);put32(b,524,0xa000);put32(b,528,0x9000);
 auto descriptor=std::vector<uint8_t>(b.begin()+512,b.begin()+532);
 for(size_t i=1;i<1025;++i)std::copy(descriptor.begin(),descriptor.end(),b.begin()+512+i*20);
 std::fill(b.begin()+512+1025*20,b.begin()+512+1026*20,uint8_t(0));
 const size_t nameOffset=0xa000-4096+512;std::string dll="fixture.dll";std::copy(dll.begin(),dll.end(),b.begin()+nameOffset);
 auto r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["imports"]=="partial");
 // 4096 content bytes are within the approved limit; 4097 exceeds it.
 b=importFixture();b.resize(16384);put32(b,392+8,15872);put32(b,392+16,15872);std::fill(b.begin()+706,b.begin()+706+4096,uint8_t('X'));
 r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["imports"]=="complete");
 b[706+4096]='X';r=validatedAnalyze(t.save(b).wstring());CHECK(r.report["analysis"]["stageStatus"]["imports"]=="partial");
}

TEST_CASE("M6 cumulative import string budget") {
 Temp t;auto b=importFixture();b.resize(10*1024*1024);put32(b,392+8,static_cast<uint32_t>(b.size()-512));put32(b,392+16,static_cast<uint32_t>(b.size()-512));
 put32(b,512,8192);put32(b,528,8192);size_t thunk=4608,strings=65536;
 for(size_t i=0;i<2100;++i){
  size_t pos=strings+i*4099;put32(b,thunk+i*8,static_cast<uint32_t>(pos-512+4096));put32(b,thunk+i*8+4,0);
  std::fill(b.begin()+pos+2,b.begin()+pos+4098,uint8_t('x'));auto prefix=std::to_string(i);std::copy(prefix.begin(),prefix.end(),b.begin()+pos+2);
 }
 auto r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["imports"]=="partial");
 bool limit=false;for(auto d:r.report["diagnostics"])if(d["code"]=="LIMIT_EXCEEDED")limit=true;CHECK(limit);
}

#ifdef ANALYZER_TESTING
TEST_CASE("M6 metadata buffer and probe count budget fault fixtures") {
 struct Reset {~Reset(){testMetadataLimit(false);testProbeBudget(false);}} reset;
 wchar_t exe[32768]{};REQUIRE(GetModuleFileNameW(nullptr,exe,32768)>0);
 auto metadata=fs::path(exe).parent_path().parent_path().parent_path()/L"fixtures-x64"/L"Release"/L"metadata.exe";
 testMetadataLimit(true);auto r=validatedAnalyze(metadata.wstring());
 CHECK(r.exitCode==0);CHECK(r.report["analysis"]["stageStatus"]["versionMetadata"]=="partial");
 CHECK(r.report["application"]["fileVersion"].is_null());bool limit=false;
 for(auto d:r.report["diagnostics"])if(d["code"]=="LIMIT_EXCEEDED")limit=true;CHECK(limit);
 testMetadataLimit(false);Temp t;auto p=t.save(fixture(),L"app.exe");testProbeBudget(true);
 r=validatedAnalyze(p.wstring());CHECK(r.exitCode==0);auto d=r.report["staticAnalysis"]["directory"];
 CHECK(d["plannedProbeCount"]==130);CHECK(d["attemptedProbeCount"]==128);CHECK(d["probes"].size()==130);
 CHECK(d["probes"][128]["state"]=="not_run");CHECK(d["probes"][129]["state"]=="not_run");
 CHECK(r.report["analysis"]["stageStatus"]["directorySignatures"]=="partial");
}
#endif

TEST_CASE("M6 short non-PE and declared import directory extent") {
 Temp t;
 for(size_t length:{size_t(0),size_t(1),size_t(10),size_t(100)}){
  auto r=validatedAnalyze(t.save(std::vector<uint8_t>(length,'X')).wstring());
  CHECK(r.exitCode==4);CHECK(r.report["diagnostics"][0]["code"]=="NON_PE");
 }
 auto b=importFixture();put32(b,152+112+12,0xfffffff0);
 auto r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==4);
 CHECK(r.report["diagnostics"][0]["code"]=="RVA_BOUNDS");
}

TEST_CASE("M6 mixed-case duplicate import sorting and invalid bound fallback") {
 Temp t;auto b=importFixture();put32(b,152+112+12,60);
 std::copy_n(b.begin()+512,20,b.begin()+532);put32(b,532+12,4484);
 std::string dll="kernel32.DLL";std::copy(dll.begin(),dll.end(),b.begin()+900);
 put32(b,584,4388);put32(b,592,4288);std::string lowerSymbol="getlocaltime";std::copy(lowerSymbol.begin(),lowerSymbol.end(),b.begin()+806);
 auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);
 auto m=r.report["staticAnalysis"]["imports"]["normal"]["modules"];REQUIRE(m.size()==1);
 CHECK(m[0]["dll"]=="kernel32.dll");REQUIRE(m[0]["symbols"].size()==2);
 CHECK(m[0]["symbols"][0]["name"]=="GetLocalTime");CHECK(m[0]["symbols"][1]["name"]=="getlocaltime");
 b=importFixture(true,false,true);put32(b,580,1);r=validatedAnalyze(t.save(b).wstring());CHECK(r.exitCode==4);CHECK(r.report["diagnostics"][0]["code"]=="IMPORT_BOUND_OR_INVALID");
}
TEST_CASE("M6 delay-only named fixture is parsed with timezone hint") {
 Temp t;auto b=importFixture();put32(b,152+112+8,0);put32(b,152+112+12,0);
 put32(b,152+112+13*8,4096);put32(b,152+112+13*8+4,64);
 std::fill(b.begin()+512,b.begin()+576,uint8_t(0));put32(b,512,1);put32(b,516,4224);put32(b,524,4160);put32(b,528,4160);
 auto r=validatedAnalyze(t.save(b).wstring());REQUIRE(r.exitCode==0);
 CHECK(r.report["staticAnalysis"]["imports"]["normal"]["modules"].empty());
 CHECK(r.report["staticAnalysis"]["imports"]["delay"]["directoryPresent"]==true);
 CHECK(r.report["staticAnalysis"]["imports"]["delay"]["status"]=="complete");
 REQUIRE(r.report["staticAnalysis"]["imports"]["delay"]["modules"].size()==1);
 CHECK(r.report["staticAnalysis"]["imports"]["delay"]["modules"][0]["dll"]=="kernel32.dll");
 CHECK(r.report["timezoneSources"]["win32Api"]=="possible");
 CHECK_FALSE(r.report["timezoneSourceEvidence"]["win32Api"].empty());
}
TEST_CASE("M6 distant decoys no-anchor Qt and full semantic determinism") {
 Temp t;auto nested=t.p/L"selected";fs::create_directory(nested);auto p=t.save(fixture(),L"selected/app.exe");
 std::ofstream(t.p/L"Qt6Core.dll")<<"parent decoy";fs::create_directories(nested/L"deep"/L"resources");std::ofstream(nested/L"deep"/L"resources"/L"app.asar")<<"deep decoy";
 auto first=validatedAnalyze(p.wstring()).report;CHECK(first["framework"]["candidates"].empty());CHECK(first["staticAnalysis"]["directory"]["attemptedProbeCount"]==38);
 fs::create_directories(nested/L"platforms");std::ofstream(nested/L"Qt6Core.dll")<<"x";std::ofstream(nested/L"platforms"/L"qwindows.dll")<<"x";
 first=validatedAnalyze(p.wstring()).report;CHECK(first["framework"]["type"]=="unknown");CHECK(score(first,"qt")==.30);
 for(int i=0;i<2;++i){auto again=validatedAnalyze(p.wstring()).report;first["analysis"].erase("startedAt");first["analysis"].erase("durationMs");again["analysis"].erase("startedAt");again["analysis"].erase("durationMs");CHECK(first==again);}
}

