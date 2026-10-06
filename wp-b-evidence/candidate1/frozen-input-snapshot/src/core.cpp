#include "runtime.h"
#include <bcrypt.h>
#include <array>
#include <chrono>
#include <sstream>
#include <iomanip>
#include <algorithm>
namespace analyzer {
std::string utf8(const std::wstring& w){
 if(w.empty())return {};
 int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
 if(!n)throw Error(3,"INVALID_UNICODE","fileIdentity","Invalid Unicode",GetLastError());
 std::string s(n,'\0');WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,w.data(),static_cast<int>(w.size()),s.data(),n,nullptr,nullptr);return s;
}
std::wstring wide(const std::string& s){
 if(s.empty())return {};
 int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
 if(!n)throw Error(3,"INVALID_UNICODE","fileIdentity","Invalid UTF-8",GetLastError());
 std::wstring w(n,L'\0');MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),w.data(),n);return w;
}
std::string lower(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c=static_cast<char>(c+('a'-'A'));return s;}
std::wstring extended(const std::wstring& s){return L"\\\\?\\"+s;}
std::wstring localPath(const std::wstring& input){
 if(input.empty()||input.find(L'\0')!=std::wstring::npos)throw Error(3,"PATH_REJECTED","fileIdentity","Empty or embedded NUL path");
 std::wstring s=input;std::replace(s.begin(),s.end(),L'/',L'\\');
 if(s.rfind(L"\\\\?\\",0)==0){
  if(s.size()<7||s[5]!=L':'||s[6]!=L'\\')throw Error(3,"PATH_REJECTED","fileIdentity","Only local drive paths supported");
  s=s.substr(4);
 }
 if(s.rfind(L"\\\\",0)==0)throw Error(3,"PATH_REJECTED","fileIdentity","Network/device paths unsupported");
 for(size_t i=0;i<s.size();++i)if(s[i]==L':'&&i!=1)throw Error(3,"PATH_REJECTED","fileIdentity","Alternate streams unsupported");
 DWORD n=GetFullPathNameW(s.c_str(),0,nullptr,nullptr);
 if(!n)throw Error(3,"PATH_REJECTED","fileIdentity","Cannot resolve path",GetLastError());
 std::wstring full(n,L'\0');DWORD written=GetFullPathNameW(s.c_str(),n,full.data(),nullptr);
 if(!written||written>=n)throw Error(3,"PATH_REJECTED","fileIdentity","Cannot resolve path",GetLastError());
 full.resize(written);
 if(full.size()<3||full[1]!=L':'||full[2]!=L'\\')throw Error(3,"PATH_REJECTED","fileIdentity","Local drive required");
 auto drive=full.substr(0,3);auto type=GetDriveTypeW(drive.c_str());
 if(type!=DRIVE_FIXED&&type!=DRIVE_REMOVABLE)throw Error(3,"PATH_REJECTED","fileIdentity","Only local disks supported");
 for(const auto& part:fs::path(full).relative_path()){
  auto p=part.wstring();
  if(p.empty())continue;
  if(p.back()==L'.'||p.back()==L' ')throw Error(3,"PATH_REJECTED","fileIdentity","Ambiguous trailing dot or space");
  auto stem=lower(utf8(p.substr(0,p.find(L'.'))));
  if(stem=="con"||stem=="prn"||stem=="aux"||stem=="nul"||stem=="conin$"||stem=="conout$"||
    (stem.size()==4&&(stem.substr(0,3)=="com"||stem.substr(0,3)=="lpt")&&stem[3]>='1'&&stem[3]<='9'))
   throw Error(3,"PATH_REJECTED","fileIdentity","Reserved device name");
 }
 return full;
}
std::vector<Handle> protectPath(const std::wstring& path,bool allowMissing){
 std::vector<Handle> held;fs::path p(path),current=p.root_path();
 HANDLE root=CreateFileW(extended(current.wstring()).c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(root==INVALID_HANDLE_VALUE)throw Error(3,"PATH_ACCESS","fileIdentity","Cannot inspect volume root",GetLastError());
 held.emplace_back(root);
 for(const auto& part:p.relative_path()){
  current/=part;
  HANDLE h=CreateFileW(extended(current.wstring()).c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(h==INVALID_HANDLE_VALUE){DWORD e=GetLastError();if(allowMissing&&(e==ERROR_FILE_NOT_FOUND||e==ERROR_PATH_NOT_FOUND))break;
   throw Error(3,"PATH_ACCESS","fileIdentity","Cannot inspect path component: "+utf8(current.wstring()),e);}
  held.emplace_back(h);BY_HANDLE_FILE_INFORMATION info{};
  if(!GetFileInformationByHandle(h,&info))throw Error(3,"PATH_ACCESS","fileIdentity","Cannot inspect path identity",GetLastError());
  if(info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN))
   throw Error(3,"REPARSE_OR_PLACEHOLDER","fileIdentity","Reparse point or unavailable placeholder rejected");
  if(GetFileType(h)!=FILE_TYPE_DISK)throw Error(3,"PATH_REJECTED","fileIdentity","Non-disk file rejected");
 }
 return held;
}
std::string timestamp(FILETIME ft){
 SYSTEMTIME st{};if(!FileTimeToSystemTime(&ft,&st))throw Error(3,"INVALID_TIMESTAMP","fileIdentity","Invalid file time",GetLastError());
 char b[40]{};sprintf_s(b,"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond,st.wMilliseconds);return b;
}
std::string now(){FILETIME f{};GetSystemTimeAsFileTime(&f);return timestamp(f);}
File::File(const std::wstring& requested):path(localPath(requested)),parents(protectPath(path)){
 BY_HANDLE_FILE_INFORMATION kind{};if(GetFileInformationByHandle(parents.back().h,&kind)&&(kind.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))throw Error(3,"INPUT_TYPE","fileIdentity","Input is a directory");
 if(lower(utf8(fs::path(path).extension().wstring()))!=".exe")throw Error(3,"INPUT_TYPE","fileIdentity","Expected .exe extension");
 handle=Handle(CreateFileW(extended(path).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
 if(handle.h==INVALID_HANDLE_VALUE)throw Error(3,"INPUT_OPEN","fileIdentity","Cannot open input read-only",GetLastError());
 if(!GetFileInformationByHandle(handle.h,&initial))throw Error(3,"INPUT_IDENTITY","fileIdentity","Cannot query input identity",GetLastError());
 if(initial.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))throw Error(3,"INPUT_TYPE","fileIdentity","Input must be ordinary file");
 if(GetFileType(handle.h)!=FILE_TYPE_DISK)throw Error(3,"INPUT_TYPE","fileIdentity","Input must be a disk file");
 path=handlePath(handle.h);
 size=(uint64_t(initial.nFileSizeHigh)<<32)|initial.nFileSizeLow;

}
std::vector<uint8_t> File::read(uint64_t offset,size_t count){
 if(offset>size||count>size-offset)throw Error(4,"TRUNCATED","peHeaders","Read outside file at "+std::to_string(offset));
 if(count>1024*1024)throw Error(5,"READ_BUDGET","peHeaders","Internal read budget exceeded");
 LARGE_INTEGER pos{};pos.QuadPart=static_cast<LONGLONG>(offset);
 if(!SetFilePointerEx(handle.h,pos,nullptr,FILE_BEGIN))throw Error(3,"INPUT_READ","fileIdentity","Cannot seek input",GetLastError());
 std::vector<uint8_t> bytes(count);DWORD got=0;
 if(count&&(!ReadFile(handle.h,bytes.data(),static_cast<DWORD>(count),&got,nullptr)||got!=count))
  throw Error(3,"INPUT_READ","fileIdentity","Cannot read input bytes",GetLastError());
 return bytes;
}
void File::check(){
 BY_HANDLE_FILE_INFORMATION end{};
 if(!GetFileInformationByHandle(handle.h,&end))throw Error(3,"INPUT_IDENTITY","fileIdentity","Cannot recheck identity",GetLastError());
 if(end.dwVolumeSerialNumber!=initial.dwVolumeSerialNumber||end.nFileIndexHigh!=initial.nFileIndexHigh||end.nFileIndexLow!=initial.nFileIndexLow||
 end.nFileSizeHigh!=initial.nFileSizeHigh||end.nFileSizeLow!=initial.nFileSizeLow||CompareFileTime(&end.ftLastWriteTime,&initial.ftLastWriteTime)!=0)
 throw Error(3,"IDENTITY_CHANGED","fileIdentity","Input identity changed");
}
struct Hash {
 BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE h=nullptr;
 Hash(){
  auto s=BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0);
  if(s<0)throw Error(5,"HASH_FAILURE","fileIdentity","Cannot open SHA256 provider",static_cast<DWORD>(s));
  s=BCryptCreateHash(alg,&h,nullptr,0,nullptr,0,0);
  if(s<0){BCryptCloseAlgorithmProvider(alg,0);alg=nullptr;throw Error(5,"HASH_FAILURE","fileIdentity","Cannot create hash",static_cast<DWORD>(s));}
 }
 ~Hash(){if(h)BCryptDestroyHash(h);if(alg)BCryptCloseAlgorithmProvider(alg,0);}
 void add(const uint8_t* p,size_t n){auto s=BCryptHashData(h,const_cast<PUCHAR>(p),static_cast<ULONG>(n),0);if(s<0)throw Error(5,"HASH_FAILURE","fileIdentity","Cannot hash data",static_cast<DWORD>(s));}
 std::string finish(){
  std::array<uint8_t,32> bytes{};
  auto s=BCryptFinishHash(h,bytes.data(),32,0);
  if(s<0)throw Error(5,"HASH_FAILURE","fileIdentity","Cannot finish hash",static_cast<DWORD>(s));
  constexpr char digits[]="0123456789abcdef";
  std::array<char,64> hex{};
  for(std::size_t i=0;i<bytes.size();++i){
   hex[2*i]=digits[bytes[i]>>4];hex[2*i+1]=digits[bytes[i]&15];
  }
  // The only C++ allocation in hex encoding. Resource failure propagates;
  // it must never become an empty/partial digest or an identity rejection.
  return std::string(hex.data(),hex.size());
 }
};
std::string File::hash(){Hash h;for(uint64_t p=0;p<size;){auto b=read(p,static_cast<size_t>(std::min<uint64_t>(1024*1024,size-p)));h.add(b.data(),b.size());p+=b.size();}return h.finish();}
std::string sha256(const std::string& s){Hash h;h.add(reinterpret_cast<const uint8_t*>(s.data()),s.size());return h.finish();}
Json envelope(const std::wstring& requested){
 Json stage={{"fileIdentity","not_run"},{"peHeaders","not_run"},{"imports","not_run"},{"versionMetadata","not_run"},{"directorySignatures","not_run"}};
 Json tz={{"win32Api","unknown"},{"registry","unknown"},{"icu","unknown"},{"java","unknown"},{"node","unknown"}},te;
 for(auto it=tz.begin();it!=tz.end();++it)te[it.key()]=Json::array();
 return {
 {"schemaVersion",1},{"schemaRevision",3},{"analyzerVersion","0.3.0"},{"rulesetVersion","0.1-r2"},
 {"application",{{"requestedPath",utf8(requested)},{"path",nullptr},{"name",nullptr},{"sha256",nullptr},{"fileVersion",nullptr},{"productName",nullptr},{"companyName",nullptr},{"architecture","unknown"},{"runtimeArchitecture","unknown"},{"fileSize",nullptr},{"lastWriteTime",nullptr},{"identityStatus","unavailable"},{"metadataProvenance",nullptr},{"metadataLanguage",nullptr}}},
 {"capabilities",{{"staticAnalysis",true},{"runtimeAnalysis",true},{"apiTrace",true},{"registryTrace",false}}},
 {"analysis",{{"mode","static"},{"status","complete"},{"startedAt",now()},{"durationMs",0},{"stageStatus",stage}}},
 {"framework",{{"type","unknown"},{"confidence",0.0},{"confidenceLevel","unknown"},{"scoreMeaning","heuristic_not_probability"},{"evidenceIds",Json::array()},{"components",Json::array()},{"candidates",Json::array()}}},
 {"staticBaseline",nullptr},{"runtimeObservation",runtimeEmpty()},{"processModel",{{"type","unknown"}}},{"timezoneSources",tz},{"timezoneSourceEvidence",te},{"recommendedAdapters",Json::array()},{"evidence",Json::array()},
 {"staticAnalysis",{{"pe",{{"machine",nullptr},{"format","unknown"},{"characteristics",nullptr},{"isDll",nullptr},{"clrHeaderStatus","not_assessed"}}},{"imports",{{"normal",{{"status","not_run"},{"modules",Json::array()}}},{"delay",{{"status","not_supported"},{"directoryPresent",nullptr}}}}},{"directory",{{"root",nullptr},{"strategy","fixed_probes"},{"status","not_run"},{"plannedProbeCount",0},{"attemptedProbeCount",0},{"probes",Json::array()}}}}},
 {"diagnostics",Json::array()},
 {"limitations",{"STATIC_ONLY","NO_DELAY_IMPORT_PARSING","NO_DEPENDENCY_TRAVERSAL","DYNAMIC_RESOLUTION_NOT_EXCLUDED","FILENAME_SIGNATURES_NOT_AUTHENTICATION","DIRECTORY_METADATA_NOT_SNAPSHOT","TIMEZONE_USAGE_NOT_VERIFIED","REPORT_CONTAINS_LOCAL_PATHS"}}
 };
}
void diagnostic(Json& r,std::string code,std::string severity,std::string stage,std::string message,DWORD native){
 r["diagnostics"].push_back({{"code",code},{"severity",severity},{"stage",stage},{"message",message},{"nativeError",native?Json(native):Json(nullptr)}});
}
void partial(Json& r,const std::string& stage,const std::string& code,const std::string& message){r["analysis"]["status"]="partial";r["analysis"]["stageStatus"][stage]="partial";diagnostic(r,code,"warning",stage,message);}
Result analyze(const std::wstring& requested){
 Result out{envelope(requested)};auto& r=out.report;auto start=std::chrono::steady_clock::now();
 try{
  File f(requested);auto& a=r["application"];
  a["path"]=utf8(f.path);a["name"]=utf8(fs::path(f.path).filename().wstring());a["fileSize"]=f.size;a["lastWriteTime"]=timestamp(f.initial.ftLastWriteTime);
  if(f.size>uint64_t(1024)*1024*1024)throw Error(4,"FILE_SIZE_LIMIT","fileIdentity","Input exceeds 1 GiB");
  a["sha256"]=f.hash();f.check();a["identityStatus"]="checked";r["analysis"]["stageStatus"]["fileIdentity"]="complete";
  Pe pe(f,r);
  collectImports(pe,r);
  collectMetadata(f,r,versionResourceState(pe));
  collectDirectory(f,r);
  applyRules(r);
  f.check();
 }catch(const Error& e){
  out.exitCode=e.exitCode;r["analysis"]["status"]="failed";r["analysis"]["stageStatus"][e.stage]="failed";
  if(e.stage=="imports")r["staticAnalysis"]["imports"]["normal"]["status"]="failed";
  if(e.code=="IDENTITY_CHANGED"){r["application"]["identityStatus"]="changed";for(auto k:{"fileVersion","productName","companyName","metadataLanguage","metadataProvenance"})r["application"][k]=nullptr;auto& facts=r["evidence"];facts.erase(std::remove_if(facts.begin(),facts.end(),[](const Json& e){return e["method"]=="version_resource";}),facts.end());}
  diagnostic(r,e.code,"error",e.stage,e.what(),e.native);
  r["framework"]=envelope(requested)["framework"];for(auto& v:r["timezoneSources"].items())v.value()="unknown";for(auto& v:r["timezoneSourceEvidence"].items())v.value()=Json::array();
 }catch(const std::exception& e){out.exitCode=5;r["analysis"]["status"]="failed";diagnostic(r,"INTERNAL_ERROR","error","internal",e.what());}
 if(out.exitCode){r["framework"]=envelope(requested)["framework"];for(auto& v:r["timezoneSources"].items())v.value()="unknown";for(auto& v:r["timezoneSourceEvidence"].items())v.value()=Json::array();}
 r["analysis"]["durationMs"]=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();return out;
}
std::string summary(const Json& r){
 std::ostringstream o;o<<"Analyzer "<<r["analyzerVersion"].get<std::string>()<<" — static analysis\n";
 o<<"Status: "<<r["analysis"]["status"]<<"\nPath: "<<r["application"]["path"].dump()<<"\nSHA-256: "<<r["application"]["sha256"]<<"\n";
 o<<"File architecture: "<<r["application"]["architecture"]<<"; runtime architecture: unknown (not observed)\n";
 o<<"Framework: "<<r["framework"]["type"]<<"; heuristic score: "<<r["framework"]["confidence"]<<" (not probability)\n";
 o<<"Candidates: "<<r["framework"]["candidates"].dump()<<"\nStages: "<<r["analysis"]["stageStatus"].dump()<<"\n";
 o<<"Normal imports: "<<r["staticAnalysis"]["imports"]["normal"].dump()<<"\nEvidence: "<<r["evidence"].dump()<<"\n";
 o<<"Timezone hints: "<<r["timezoneSources"].dump()<<"\nDiagnostics: "<<r["diagnostics"].dump()<<"\nLimitations: "<<r["limitations"].dump()<<"\n";
 o<<"Actual timezone paths still require future runtime verification.\n";
 // JSON dumps escape control characters; no raw target strings are printed.
 return o.str();
}
}

