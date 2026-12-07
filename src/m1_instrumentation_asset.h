#pragma once
#include "core.h"
#include <limits>
namespace analyzer::m1 {
// Fixed instrumentation DLL only. This is not Analyzer's EXE input File.
struct InstrumentationAsset {
 std::wstring path;std::vector<Handle> parents;Handle handle;BY_HANDLE_FILE_INFORMATION initial{};
 InstrumentationAsset(const std::wstring& requested,const std::string& expectedHash,std::uint64_t expectedBytes,const std::string& expectedFileName="analyzer-m1-instrumentation.dll"):path(localPath(requested)){
  if(lower(utf8(fs::path(path).filename().wstring()))!=lower(expectedFileName))throw Error(5,"M1_ASSET_IDENTITY_MISMATCH","behavioralObservation","Unexpected instrumentation asset name");
  if(!expectedBytes||expectedBytes>MAXDWORD)throw Error(5,"M1_ASSET_IDENTITY_MISMATCH","behavioralObservation","Invalid compiled instrumentation size");
  parents=protectPath(path,true);
  handle=Handle(CreateFileW(extended(path).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
  if(handle.h==INVALID_HANDLE_VALUE){DWORD error=GetLastError();throw Error(5,error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND?"M1_ASSET_MISSING":"M1_ASSET_READ_FAILED","behavioralObservation","Cannot open expected instrumentation DLL",error);}
  if(!GetFileInformationByHandle(handle.h,&initial))throw Error(5,"M1_ASSET_READ_FAILED","behavioralObservation","Cannot query instrumentation identity",GetLastError());
  if(initial.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))throw Error(5,"M1_ASSET_IDENTITY_MISMATCH","behavioralObservation","Instrumentation must be a regular local DLL");
  const auto size=(std::uint64_t(initial.nFileSizeHigh)<<32)|initial.nFileSizeLow;
  if(size!=expectedBytes)throw Error(5,"M1_ASSET_IDENTITY_MISMATCH","behavioralObservation","Instrumentation size differs from compiled asset");
  path=handlePath(handle.h);
  std::string bytes(static_cast<std::size_t>(expectedBytes),'\0');DWORD got=0;
  if(!ReadFile(handle.h,bytes.data(),static_cast<DWORD>(bytes.size()),&got,nullptr)||got!=bytes.size())throw Error(5,"M1_ASSET_READ_FAILED","behavioralObservation","Cannot read bounded instrumentation bytes",GetLastError());
  if(sha256(bytes)!=expectedHash)throw Error(5,"M1_ASSET_HASH_MISMATCH","behavioralObservation","Instrumentation SHA256 differs from compiled asset");
  BY_HANDLE_FILE_INFORMATION after{};if(!GetFileInformationByHandle(handle.h,&after)||after.dwVolumeSerialNumber!=initial.dwVolumeSerialNumber||after.nFileIndexHigh!=initial.nFileIndexHigh||after.nFileIndexLow!=initial.nFileIndexLow||after.nFileSizeHigh!=initial.nFileSizeHigh||after.nFileSizeLow!=initial.nFileSizeLow||CompareFileTime(&after.ftLastWriteTime,&initial.ftLastWriteTime)!=0)throw Error(5,"M1_ASSET_IDENTITY_MISMATCH","behavioralObservation","Instrumentation identity changed during preflight");
 }
 bool release(){bool ok=true;auto one=[&](Handle& h){if(h.h!=INVALID_HANDLE_VALUE){ok=(CloseHandle(h.h)!=FALSE)&&ok;h.h=INVALID_HANDLE_VALUE;}};one(handle);for(auto& h:parents)one(h);return ok;}
};
}
