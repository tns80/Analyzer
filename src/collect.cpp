#include "core.h"
#include <map>
#include <set>
#include <algorithm>
#include <array>
namespace analyzer {
#ifdef ANALYZER_TESTING
static bool metadataLimitFault=false;void testMetadataLimit(bool v){metadataLimitFault=v;}
#endif
static uint32_t read32(const std::vector<uint8_t>& b,size_t p=0){return uint32_t(b.at(p))|uint32_t(b.at(p+1))<<8|uint32_t(b.at(p+2))<<16|uint32_t(b.at(p+3))<<24;}
std::string evidence(Json& r,std::string method,std::string artifact,std::string locator,std::string category,std::string key,Json value,std::string detail){
 if(r["application"]["sha256"].is_null())throw Error(5,"EVIDENCE_WITHOUT_HASH","internal","Evidence requires complete hash");
 Json fields=Json::array({r["application"]["sha256"],method,artifact,locator,value});auto id="s:"+sha256(fields.dump());
 // Collectors already deduplicate their facts; avoid quadratic scans at the import budget.
 r["evidence"].push_back({{"id",id},{"source","static"},{"category",category},{"key",key},{"value",value},{"confidence",1.0},{"detail",detail},{"method",method},{"artifact",artifact},{"locator",locator}});
 return id;
}
static constexpr const char* tzApis[]={"GetTimeZoneInformation","GetDynamicTimeZoneInformation","GetTimeZoneInformationForYear","GetLocalTime","SystemTimeToTzSpecificLocalTime","SystemTimeToTzSpecificLocalTimeEx","TzSpecificLocalTimeToSystemTime","TzSpecificLocalTimeToSystemTimeEx","FileTimeToLocalFileTime","LocalFileTimeToFileTime"};
static constexpr const char* regApis[]={"RegOpenKeyExA","RegOpenKeyExW","RegQueryValueExA","RegQueryValueExW","RegGetValueA","RegGetValueW"};
static uint32_t checkedRva(uint32_t r,uint64_t off){if(uint64_t(r)+off>UINT32_MAX)throw Error(4,"IMPORT_OVERFLOW","imports","Import RVA overflow");return static_cast<uint32_t>(r+off);}
struct ImportBudget {size_t chars=0,symbols=0;};
static std::string importString(Pe& p,uint32_t rva,ImportBudget& budget){
 std::string s;
 while(s.size()<=4096){
  auto current=checkedRva(rva,s.size());auto offset=p.map(current,1);
  uint64_t available=current<p.headers?p.headers-current:0;
  if(!available)for(auto section:p.sections)if(current>=section.va&&uint64_t(current)-section.va<section.rawSize){available=section.rawSize-(current-section.va);break;}
  auto chunk=p.file.read(offset,static_cast<size_t>(std::min<uint64_t>({available,256,4097-s.size()})));
  for(auto c:chunk){
   if(!c){try{wide(s);}catch(const Error&){throw Error(4,"IMPORT_ENCODING","imports","Import name is not valid UTF-8");}return s;}
   if(s.size()>=4096||budget.chars>=8*1024*1024)throw Error(0,"LIMIT_EXCEEDED","imports","Import string budget reached");
   s.push_back(static_cast<char>(c));++budget.chars;
  }
 }
 throw Error(0,"LIMIT_EXCEEDED","imports","Import string budget reached");
}

void collectImports(Pe& p,Json& r){
 auto& normal=r["staticAnalysis"]["imports"]["normal"];normal["status"]="complete";r["analysis"]["stageStatus"]["imports"]="complete";
 struct Module {std::string original;std::map<std::string,Json> symbols;};
 std::map<std::string,Module> modules;ImportBudget budget;bool limited=false;
 auto [base,extent]=p.dir(1);
 try{
  if((base==0)!=(extent==0))throw Error(4,"IMPORT_DIRECTORY","imports","Inconsistent import directory");
  if(base){
   p.map(base,extent); // Validate the declared directory extent, including trailing bytes.
   bool terminated=false;
   for(size_t i=0;i<=1024;++i){

    if(uint64_t(i)*20+20>extent)throw Error(4,"IMPORT_TERMINATOR","imports","No bounded import descriptor terminator");
    auto d=p.file.read(p.map(checkedRva(base,i*20),20),20);
    if(std::all_of(d.begin(),d.end(),[](auto c){return c==0;})){terminated=true;break;}
    if(i==1024)throw Error(0,"LIMIT_EXCEEDED","imports","Import DLL budget reached");
    auto oft=read32(d),name=read32(d,12),ft=read32(d,16);
    if(!name||(!oft&&!ft))throw Error(4,"IMPORT_DESCRIPTOR","imports","Missing name or thunk");
    auto original=importString(p,name,budget);if(original.empty())throw Error(4,"IMPORT_NAME","imports","Empty DLL name");
    auto dll=lower(original);auto& m=modules[dll];if(m.original.empty()||original<m.original)m.original=original;
    uint32_t thunk=oft?oft:ft;size_t width=p.is64?8:4;
    for(size_t j=0;;++j){
     auto b=p.file.read(p.map(checkedRva(thunk,j*width),width),width);uint64_t v=read32(b);
     if(p.is64)v|=uint64_t(read32(b,4))<<32;if(!v)break;
     if(budget.symbols>=32768)throw Error(0,"LIMIT_EXCEEDED","imports","Import symbol budget reached");
     ++budget.symbols;uint64_t flag=p.is64?0x8000000000000000ULL:0x80000000ULL;
     if(v&flag){
      if(v&~(flag|0xffffULL))throw Error(4,"IMPORT_ORDINAL","imports","Invalid ordinal thunk bits");
      auto n=v&0xffff;m.symbols["o:"+std::to_string(n)]={{"name",nullptr},{"ordinal",n}};
     }else{
      if(v>UINT32_MAX)throw Error(4,"IMPORT_BOUND_OR_INVALID","imports","Bound/invalid name thunk cannot be resolved");
      p.map(static_cast<uint32_t>(v),2);
      auto fn=importString(p,checkedRva(static_cast<uint32_t>(v),2),budget);
      if(fn.empty())throw Error(4,"IMPORT_NAME","imports","Empty function name");
      m.symbols["n:"+fn]={{"name",fn},{"ordinal",nullptr}};
     }
    }
   }
   if(!terminated)throw Error(4,"IMPORT_TERMINATOR","imports","Unterminated import descriptors");
  }
 }catch(const Error& e){
  if(e.exitCode!=0)throw;
  limited=true;partial(r,"imports","LIMIT_EXCEEDED",e.what());normal["status"]="partial";
 }
 for(const auto& [dll,m]:modules){
  Json symbols=Json::array();for(const auto& [k,s]:m.symbols){(void)k;symbols.push_back(s);}
  std::sort(symbols.begin(),symbols.end(),[](const Json& a,const Json& b){
   if(a["name"].is_null()!=b["name"].is_null())return !a["name"].is_null();
   return a["name"].is_null()?a["ordinal"].get<uint64_t>()<b["ordinal"].get<uint64_t>():a["name"].get<std::string>()<b["name"].get<std::string>();});
  normal["modules"].push_back({{"dll",dll},{"originalDll",m.original},{"symbols",symbols}});
  evidence(r,"pe_import","<target>","imports/"+dll,"import","import_dll",{{"dll",dll},{"originalDll",m.original}},"Main EXE normal import descriptor");
  for(const auto& s:symbols){
   bool tz=false,reg=false;std::string symbol=s["name"].is_null()?"#"+s["ordinal"].dump():s["name"].get<std::string>();
   if(!s["name"].is_null()){tz=std::find(std::begin(tzApis),std::end(tzApis),symbol)!=std::end(tzApis);reg=std::find(std::begin(regApis),std::end(regApis),symbol)!=std::end(regApis);}
   auto id=evidence(r,"pe_import","<target>","imports/"+dll+"/"+(s["name"].is_null()?"ordinal/":"name/")+symbol,tz?"timezone":"import",reg?"generic_registry":"import_symbol",{{"dll",dll},{"name",s["name"]},{"ordinal",s["ordinal"]}},"Static import only; execution and implementation identity not verified");
   if(tz){r["timezoneSources"]["win32Api"]="possible";r["timezoneSourceEvidence"]["win32Api"].push_back(id);}
  }
 }
 (void)limited;
 auto& delay=r["staticAnalysis"]["imports"]["delay"];delay["modules"]=Json::array();
 auto [dBase,dExtent]=p.dir(13);
 if(!dBase&&!dExtent){delay["status"]="not_applicable";}
 else{
  delay["status"]="complete";
  std::map<std::string,Module> delayModules;ImportBudget delayBudget;
  try{
   if(!dBase||dExtent<32)throw Error(4,"DELAY_IMPORT_INVALID","imports","Inconsistent or truncated delay import directory");
   p.map(dBase,dExtent);
   bool dTerminated=false;
   for(size_t i=0;i<=1024;++i){
    if(uint64_t(i)*32+32>dExtent)throw Error(4,"DELAY_IMPORT_INVALID","imports","No bounded delay import descriptor terminator");
    auto d=p.file.read(p.map(checkedRva(dBase,i*32),32),32);
    if(std::all_of(d.begin(),d.end(),[](auto c){return c==0;})){dTerminated=true;break;}
    if(i==1024)throw Error(0,"LIMIT_EXCEEDED","imports","Delay import DLL budget reached");
    auto attrs=read32(d,0),rawName=read32(d,4),rawInt=read32(d,16);
    auto toRva=[&](uint32_t raw)->uint32_t{
     if(!raw)return 0;
     if(attrs&1u)return raw;
     if(uint64_t(raw)<p.imageBase||uint64_t(raw)-p.imageBase>UINT32_MAX)throw Error(4,"DELAY_IMPORT_INVALID","imports","VA-based delay import address outside image base");
     return static_cast<uint32_t>(uint64_t(raw)-p.imageBase);
    };
    const uint32_t nameRva=toRva(rawName),intRva=toRva(rawInt);
    if(!nameRva||!intRva)throw Error(4,"DELAY_IMPORT_INVALID","imports","Missing delay import name or INT thunk");
    auto original=importString(p,nameRva,delayBudget);if(original.empty())throw Error(4,"DELAY_IMPORT_INVALID","imports","Empty delay import DLL name");
    auto dll=lower(original);auto& m=delayModules[dll];if(m.original.empty()||original<m.original)m.original=original;
    size_t width=p.is64?8:4;
    for(size_t j=0;;++j){
     auto b=p.file.read(p.map(checkedRva(intRva,j*width),width),width);uint64_t v=read32(b);
     if(p.is64)v|=uint64_t(read32(b,4))<<32;if(!v)break;
     if(delayBudget.symbols>=32768)throw Error(0,"LIMIT_EXCEEDED","imports","Delay import symbol budget reached");
     ++delayBudget.symbols;uint64_t flag=p.is64?0x8000000000000000ULL:0x80000000ULL;
     if(v&flag){
      if(v&~(flag|0xffffULL))throw Error(4,"DELAY_IMPORT_INVALID","imports","Invalid delay ordinal thunk bits");
      auto n=v&0xffff;m.symbols["o:"+std::to_string(n)]={{"name",nullptr},{"ordinal",n}};
     }else{
      uint32_t hintRva=0;
      if(attrs&1u){if(v>UINT32_MAX)throw Error(4,"DELAY_IMPORT_INVALID","imports","Invalid delay name thunk RVA");hintRva=static_cast<uint32_t>(v);}
      else{if(v<p.imageBase||v-p.imageBase>UINT32_MAX)throw Error(4,"DELAY_IMPORT_INVALID","imports","Invalid VA-based delay name thunk");hintRva=static_cast<uint32_t>(v-p.imageBase);}
      p.map(hintRva,2);
      auto fn=importString(p,checkedRva(hintRva,2),delayBudget);
      if(fn.empty())throw Error(4,"DELAY_IMPORT_INVALID","imports","Empty delay function name");
      m.symbols["n:"+fn]={{"name",fn},{"ordinal",nullptr}};
     }
    }
   }
   if(!dTerminated)throw Error(4,"DELAY_IMPORT_INVALID","imports","Unterminated delay import descriptors");
  }catch(const Error& e){
   if(e.exitCode==3||e.exitCode==5)throw;
   partial(r,"imports",e.code,e.what());delay["status"]="partial";
  }
  for(const auto& [dll,m]:delayModules){
   Json symbols=Json::array();for(const auto& [k,s]:m.symbols){(void)k;symbols.push_back(s);}
   std::sort(symbols.begin(),symbols.end(),[](const Json& a,const Json& b){
    if(a["name"].is_null()!=b["name"].is_null())return !a["name"].is_null();
    return a["name"].is_null()?a["ordinal"].get<uint64_t>()<b["ordinal"].get<uint64_t>():a["name"].get<std::string>()<b["name"].get<std::string>();});
   delay["modules"].push_back({{"dll",dll},{"originalDll",m.original},{"symbols",symbols}});
   evidence(r,"pe_import","<target>","delay_imports/"+dll,"import","delay_import_dll",{{"dll",dll},{"originalDll",m.original}},"Main EXE delay-load import descriptor");
   for(const auto& s:symbols){
    bool tz=false,reg=false;std::string symbol=s["name"].is_null()?"#"+s["ordinal"].dump():s["name"].get<std::string>();
    if(!s["name"].is_null()){tz=std::find(std::begin(tzApis),std::end(tzApis),symbol)!=std::end(tzApis);reg=std::find(std::begin(regApis),std::end(regApis),symbol)!=std::end(regApis);}
    auto id=evidence(r,"pe_import","<target>","delay_imports/"+dll+"/"+(s["name"].is_null()?"ordinal/":"name/")+symbol,tz?"timezone":"import",reg?"generic_registry":"delay_import_symbol",{{"dll",dll},{"name",s["name"]},{"ordinal",s["ordinal"]}},"Static delay-load import only; execution and implementation identity not verified");
    if(tz){r["timezoneSources"]["win32Api"]="possible";r["timezoneSourceEvidence"]["win32Api"].push_back(id);}
   }
  }
 }
 auto [clr,clrSize]=p.dir(14);
 auto& pe=r["staticAnalysis"]["pe"];
 if(!clr&&!clrSize)pe["clrHeaderStatus"]="absent";
 else{
  try{
   if(!clr||clrSize<72)throw Error(4,"CLR_INVALID","peHeaders","CLR directory too small");
   auto b=p.file.read(p.map(clr,72),72);auto cb=read32(b),meta=read32(b,8),metaSize=read32(b,12);
   if(cb<72||cb>clrSize||!meta||!metaSize)throw Error(4,"CLR_INVALID","peHeaders","Invalid CLR declared size or metadata range");
   p.map(clr,cb);p.map(meta,metaSize);
   pe["clrHeaderStatus"]="present";pe["clrFlags"]=read32(b,16);
   evidence(r,"pe_header","<target>","pe/clr","framework","clr_header",{{"size",cb},{"flags",read32(b,16)}},"Structurally valid minimal CLR header; not execution evidence");
  }catch(const Error& e){if(e.exitCode==3||e.exitCode==5)throw;pe["clrHeaderStatus"]="invalid";partial(r,"peHeaders","CLR_INVALID",e.what());}
 }
}

int versionResourceState(Pe& p){
 auto [base,size]=p.dir(2);if(!base&&!size)return 0;
 try{
  if(!base||size<16)return 2;
  auto head=p.file.read(p.map(base,16),16);
  size_t entries=(size_t(head[12])|(size_t(head[13])<<8))+(size_t(head[14])|(size_t(head[15])<<8));
  if(entries>(size-16)/8)return 2;
  auto bytes=p.file.read(p.map(checkedRva(base,16),entries*8),entries*8);
  for(size_t i=0;i<entries;++i)if(read32(bytes,i*8)==16)return 1;
  return 0;
 }catch(const Error& e){if(e.exitCode==3||e.exitCode==5)throw;return 2;}
}

void collectMetadata(File& f,Json& r,int resourceState){
 const std::string stage="versionMetadata";auto& a=r["application"];
 auto clear=[&](){for(auto k:{"fileVersion","productName","companyName","metadataLanguage","metadataProvenance"})a[k]=nullptr;};
 if(resourceState==2){clear();partial(r,stage,"VERSION_INVALID","Invalid PE resource directory");return;}
 f.check();DWORD dummy=0;SetLastError(0);
 DWORD n=GetFileVersionInfoSizeW(extended(f.path).c_str(),&dummy);
 if(!n){auto err=GetLastError();
  if(resourceState==0&&(err==ERROR_RESOURCE_DATA_NOT_FOUND||err==ERROR_RESOURCE_TYPE_NOT_FOUND||err==ERROR_RESOURCE_NAME_NOT_FOUND||err==ERROR_RESOURCE_LANG_NOT_FOUND)){
   r["analysis"]["stageStatus"][stage]="not_applicable";return;
  }
  clear();partial(r,stage,"VERSION_QUERY_FAILED","Version size query failed");r["diagnostics"].back()["nativeError"]=err?Json(err):Json(nullptr);return;
 }
#ifdef ANALYZER_TESTING
 if(metadataLimitFault)n=2*1024*1024+1;
#endif
 if(n>2*1024*1024){clear();partial(r,stage,"LIMIT_EXCEEDED","Version resource buffer exceeds 2 MiB");return;}
 std::vector<uint8_t> buffer(n);
 if(!GetFileVersionInfoW(extended(f.path).c_str(),0,n,buffer.data())){auto err=GetLastError();clear();partial(r,stage,"VERSION_QUERY_FAILED","Version query failed");r["diagnostics"].back()["nativeError"]=err;return;}
 f.check();r["analysis"]["stageStatus"][stage]="complete";a["metadataProvenance"]="windows_version_api";
 auto within=[&](const void* p,size_t len){auto x=reinterpret_cast<uintptr_t>(p),base=reinterpret_cast<uintptr_t>(buffer.data());return x>=base&&x-base<=buffer.size()&&len<=buffer.size()-(x-base);};
 void* data=nullptr;UINT len=0;
 std::vector<std::pair<WORD,WORD>> translations;
 if(VerQueryValueW(buffer.data(),L"\\VarFileInfo\\Translation",&data,&len)){
  if(len%4||!within(data,len)){clear();partial(r,stage,"VERSION_INVALID","Invalid translation table");return;}
  for(size_t i=0;i<len/4;++i){WORD pair[2];memcpy(pair,static_cast<uint8_t*>(data)+i*4,4);translations.push_back({pair[0],pair[1]});}
 }
 std::sort(translations.begin(),translations.end());translations.erase(std::unique(translations.begin(),translations.end()),translations.end());
 for(auto [lang,cp]:translations){
  Json selected={{"fileVersion",nullptr},{"productName",nullptr},{"companyName",nullptr}};bool found=false;
  wchar_t id[16]{};swprintf_s(id,L"%04x%04x",lang,cp);
  for(auto [key,name]:std::array<std::pair<const char*,const wchar_t*>,3>{{{"fileVersion",L"FileVersion"},{"productName",L"ProductName"},{"companyName",L"CompanyName"}}}){
   auto query=L"\\StringFileInfo\\"+std::wstring(id)+L"\\"+name;data=nullptr;len=0;
   if(VerQueryValueW(buffer.data(),query.c_str(),&data,&len)&&len){
    found=true;
    if(!within(data,size_t(len)*2)){partial(r,stage,"VERSION_INVALID","String pointer outside version buffer");continue;}
    auto w=static_cast<const wchar_t*>(data);
    if(w[len-1]!=L'\0'){partial(r,stage,"VERSION_INVALID","Version string is not terminated");continue;}
    try{auto s=utf8(std::wstring(w,len-1));if(!s.empty())selected[key]=s;}
    catch(const Error&){partial(r,stage,"VERSION_INVALID_UNICODE","Version string is not valid Unicode");}
   }
  }
  if(found){for(auto& field:selected.items())a[field.key()]=field.value();a["metadataLanguage"]=utf8(id);break;}
 }
 data=nullptr;len=0;
 if(a["fileVersion"].is_null()&&VerQueryValueW(buffer.data(),L"\\",&data,&len)&&len>=sizeof(VS_FIXEDFILEINFO)&&within(data,sizeof(VS_FIXEDFILEINFO))){
  VS_FIXEDFILEINFO fixed{};memcpy(&fixed,data,sizeof(fixed));
  if(fixed.dwSignature==0xfeef04bd)a["fileVersion"]=std::to_string(HIWORD(fixed.dwFileVersionMS))+"."+std::to_string(LOWORD(fixed.dwFileVersionMS))+"."+std::to_string(HIWORD(fixed.dwFileVersionLS))+"."+std::to_string(LOWORD(fixed.dwFileVersionLS));
 }
 f.check();
 for(auto key:{"fileVersion","productName","companyName"})if(!a[key].is_null())evidence(r,"version_resource","<target>",std::string("version/")+key,"metadata",key,{{"text",a[key]},{"language",a["metadataLanguage"]},{"provenance","windows_version_api"}},"Windows version API; may include MUI data");
}
}
