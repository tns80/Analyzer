#include "core.h"
#include <algorithm>
namespace analyzer {
#ifdef ANALYZER_TESTING
static bool probeBudgetFault=false;void testProbeBudget(bool v){probeBudgetFault=v;}
#endif
std::vector<std::string> fixedPaths(const std::wstring& stem){
 std::vector<std::string> paths={
 "chrome_elf.dll","libcef.dll","icudtl.dat","resources.pak","chrome_100_percent.pak","chrome_200_percent.pak","snapshot_blob.bin","v8_context_snapshot.bin","resources/app.asar","resources/app/package.json","locales","resources",
 "Qt5Core.dll","Qt6Core.dll","Qt5Gui.dll","Qt6Gui.dll","Qt5Widgets.dll","Qt6Widgets.dll","platforms/qwindows.dll",
 "coreclr.dll","hostfxr.dll","hostpolicy.dll",utf8(stem)+".runtimeconfig.json",utf8(stem)+".deps.json",
 "jvm.dll","java.dll","java.exe","javaw.exe","jre","runtime","jre/bin/server/jvm.dll","jre/bin/java.dll","jre/bin/java.exe","jre/bin/javaw.exe","runtime/bin/server/jvm.dll","runtime/bin/java.dll","runtime/bin/java.exe","runtime/bin/javaw.exe"};
#ifdef ANALYZER_TESTING
 if(probeBudgetFault)for(size_t i=paths.size();i<130;++i)paths.push_back("test-budget/probe-"+std::to_string(i));
#endif
 std::sort(paths.begin(),paths.end(),[](const auto& a,const auto& b){return lower(a)<lower(b);});
 paths.erase(std::unique(paths.begin(),paths.end(),[](const auto& a,const auto& b){return lower(a)==lower(b);}),paths.end());return paths;
}
void collectDirectory(File& f,Json& r){
 auto root=fs::path(f.path).parent_path();auto paths=fixedPaths(fs::path(f.path).stem().wstring());auto& d=r["staticAnalysis"]["directory"];
 d["root"]=utf8(root.wstring());d["status"]="complete";d["plannedProbeCount"]=paths.size();d["attemptedProbeCount"]=0;
 r["analysis"]["stageStatus"]["directorySignatures"]="complete";
 for(size_t i=0;i<paths.size();++i){
  Json probe={{"relativePath",paths[i]},{"state","not_run"},{"fileSize",nullptr},{"lastWriteTime",nullptr},{"reasonCode",nullptr}};
  if(i>=128){probe["reasonCode"]="LIMIT_EXCEEDED";d["probes"].push_back(probe);partial(r,"directorySignatures","LIMIT_EXCEEDED","Fixed probe count exceeds budget");d["status"]="partial";continue;}
  d["attemptedProbeCount"]=i+1;
  try{
   auto path=(root/fs::path(wide(paths[i]))).wstring();auto held=protectPath(path);
   // protectPath holds every component open with no delete sharing, preventing common path replacement.
   BY_HANDLE_FILE_INFORMATION info{};if(held.empty()||!GetFileInformationByHandle(held.back().h,&info))throw Error(3,"PROBE_ACCESS","directorySignatures","Cannot query probe metadata",GetLastError());
   bool directory=(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
   probe["state"]=directory?"present_directory":"present_file";
   probe["fileSize"]=directory?Json(nullptr):Json((uint64_t(info.nFileSizeHigh)<<32)|info.nFileSizeLow);
   probe["lastWriteTime"]=timestamp(info.ftLastWriteTime);
   evidence(r,"directory_metadata",paths[i],"probe/"+paths[i],"metadata","companion_metadata",{{"state",probe["state"]},{"fileSize",probe["fileSize"]},{"lastWriteTime",probe["lastWriteTime"]}},"Fixed-path metadata only; filename is not authentication or proof of ownership");
  }catch(const Error& e){
   if(e.native==ERROR_FILE_NOT_FOUND||e.native==ERROR_PATH_NOT_FOUND){probe["state"]="absent";probe["reasonCode"]="NOT_FOUND";}
   else{
    probe["state"]=e.code=="REPARSE_OR_PLACEHOLDER"?"skipped":"error";probe["reasonCode"]=e.code;
    partial(r,"directorySignatures",e.code,"Probe "+paths[i]+": "+e.what());r["diagnostics"].back()["nativeError"]=e.native?Json(e.native):Json(nullptr);d["status"]="partial";
   }
  }
  d["probes"].push_back(probe);
 }
}
}
