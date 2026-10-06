#include "core.h"
#include <bcrypt.h>
#include <array>
namespace analyzer {
#ifdef ANALYZER_TESTING
static bool failOutput=false; void testOutputFault(bool value){failOutput=value;}
#endif
std::wstring handlePath(HANDLE h){
 DWORD n=GetFinalPathNameByHandleW(h,nullptr,0,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
 if(!n)throw Error(3,"PATH_IDENTITY","fileIdentity","Cannot normalize actual file path",GetLastError());
 std::wstring path(n,L'\0');auto len=GetFinalPathNameByHandleW(h,path.data(),n,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
 if(!len||len>=n)throw Error(3,"PATH_IDENTITY","fileIdentity","Cannot normalize actual file path",GetLastError());
 path.resize(len);if(path.rfind(L"\\\\?\\",0)==0)path=path.substr(4);
 return localPath(path);
}
static bool same(const std::wstring& a,const std::wstring& b){return CompareStringOrdinal(a.c_str(),static_cast<int>(a.size()),b.c_str(),static_cast<int>(b.size()),TRUE)==CSTR_EQUAL;}
void exportReport(const std::wstring& requested,const Json& report,const std::string& bytes){
 std::wstring temporary;Handle temp;
 try {
  auto dest=localPath(requested);auto parent=fs::path(dest).parent_path();auto locks=protectPath(parent.wstring());
  if(locks.empty())throw Error(6,"OUTPUT_PATH","output","Cannot protect output parent");
  BY_HANDLE_FILE_INFORMATION parentInfo{};
  if(!GetFileInformationByHandle(locks.back().h,&parentInfo)||!(parentInfo.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))throw Error(6,"OUTPUT_PATH","output","Output parent must be an existing directory",GetLastError());
  auto canonicalParent=handlePath(locks.back().h);dest=(fs::path(canonicalParent)/fs::path(dest).filename()).wstring();
  if(!report["application"]["path"].is_null()){
   auto input=wide(report["application"]["path"].get<std::string>());auto root=fs::path(input).parent_path();
   if(same(dest,input))throw Error(6,"OUTPUT_INPUT_CONFLICT","output","Output targets analyzed file");
   for(const auto& rel:fixedPaths(fs::path(input).stem().wstring()))if(same(dest,(root/fs::path(wide(rel))).wstring()))
    throw Error(6,"OUTPUT_SIGNATURE_CONFLICT","output","Output targets a fixed signature path");
  }
  if(GetFileAttributesW(extended(dest).c_str())!=INVALID_FILE_ATTRIBUTES)throw Error(6,"OUTPUT_EXISTS","output","Output already exists; overwrite refused");
  for(unsigned attempt=0;attempt<16;++attempt){
   std::array<uint8_t,16> random{};auto status=BCryptGenRandom(nullptr,random.data(),static_cast<ULONG>(random.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG);
   if(status<0)throw Error(6,"OUTPUT_TEMP","output","Cannot create unique temporary name",static_cast<DWORD>(status));
   std::wstring name=L".analyzer-report-";constexpr wchar_t hex[]=L"0123456789abcdef";
   for(auto c:random){name+=hex[c>>4];name+=hex[c&15];}name+=L".tmp";
   temporary=(fs::path(canonicalParent)/name).wstring();
   temp=Handle(CreateFileW(extended(temporary).c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr));
   if(temp.h!=INVALID_HANDLE_VALUE)break;DWORD err=GetLastError();
   temporary.clear();if(err!=ERROR_FILE_EXISTS&&err!=ERROR_ALREADY_EXISTS)throw Error(6,"OUTPUT_TEMP","output","Cannot create temporary report",err);
  }
  if(temp.h==INVALID_HANDLE_VALUE)throw Error(6,"OUTPUT_TEMP","output","Temporary name attempts exhausted");
  size_t offset=0;
  while(offset<bytes.size()){
   DWORD written=0,count=static_cast<DWORD>(std::min<size_t>(1024*1024,bytes.size()-offset));
   HANDLE writeHandle=temp.h;
#ifdef ANALYZER_TESTING
   if(failOutput){if(offset)writeHandle=INVALID_HANDLE_VALUE;else count=std::max<DWORD>(1,count/2);}
#endif
   if(!WriteFile(writeHandle,bytes.data()+offset,count,&written,nullptr)||written!=count)throw Error(6,"OUTPUT_WRITE","output","Cannot write complete report",GetLastError());
   offset+=written;
  }
  if(!FlushFileBuffers(temp.h))throw Error(6,"OUTPUT_FLUSH","output","Cannot flush report",GetLastError());
  temp=Handle();
  if(!MoveFileExW(extended(temporary).c_str(),extended(dest).c_str(),MOVEFILE_WRITE_THROUGH))throw Error(6,"OUTPUT_COMMIT","output","Cannot commit report without replacement",GetLastError());
  temporary.clear();
 }catch(const Error& e){temp=Handle();if(!temporary.empty())DeleteFileW(extended(temporary).c_str());throw Error(6,e.code,"output",e.what(),e.native);}
 catch(...){temp=Handle();if(!temporary.empty())DeleteFileW(extended(temporary).c_str());throw;}
}
}
