#include "core.h"
#include <psapi.h>
#include <array>
#include <fstream>
#include <iostream>
#include <algorithm>
using namespace analyzer;
size_t liveCppBytes();
struct Sample {uint64_t duration=0,size=0,during=0,after=0,live=0;DWORD handles=0;};
int wmain(int argc,wchar_t** argv){
 if(argc!=3)return 2;
 std::array<Sample,103> samples{};uint64_t peak=0;
 for(size_t i=0;i<samples.size();++i){
  {auto result=analyze(argv[1]);if(result.exitCode||result.report["analysis"]["status"]!="complete"){std::cerr<<result.report.dump();return 1;}
   PROCESS_MEMORY_COUNTERS_EX memory{};memory.cb=sizeof(memory);
   if(!GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory),sizeof(memory)))return 1;
   peak=std::max<uint64_t>(peak,memory.PeakPagefileUsage);
   samples[i].during=memory.PrivateUsage;samples[i].duration=result.report["analysis"]["durationMs"];samples[i].size=result.report["application"]["fileSize"];
  }
  PROCESS_MEMORY_COUNTERS_EX after{};after.cb=sizeof(after);
  if(!GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&after),sizeof(after))||!GetProcessHandleCount(GetCurrentProcess(),&samples[i].handles))return 1;
  samples[i].after=after.PrivateUsage;samples[i].live=liveCppBytes();
 }
 // Allocate the measurement report only after the monitored loop.
 Json rows=Json::array();uint64_t early=0;bool handlesStable=true,allocationsStable=true;
 for(size_t i=0;i<samples.size();++i){
  auto s=samples[i];
  rows.push_back({{"iteration",i},{"condition",i==0?"first analysis in fresh process; OS disk cache not flushed":i<3?"same-process warm measurement":"100 repeated analyses in same process"},{"durationMs",s.duration},{"fileSize",s.size},{"privateBytesDuringReport",s.during},{"privateBytesAfterRelease",s.after},{"handles",s.handles},{"liveCppBytesAfterRelease",s.live}});
  if(i>=3&&i<13)early=std::max(early,s.after);
  if(i>=3&&s.handles!=samples[3].handles)handlesStable=false;
  if(i>=3&&s.live!=samples[3].live)allocationsStable=false;
 }
 auto last=samples.back().after;bool pass=peak<=128*1024*1024&&handlesStable&&allocationsStable;
 Json report={{"peakPrivateCommitBytes",peak},{"peakMethod","GetProcessMemoryInfo.PeakPagefileUsage; process private commit high-water mark"},{"limitBytes",128*1024*1024},{"handlesStable",handlesStable},{"liveCppAllocationsStable",allocationsStable},{"allocationMethod","Test executable global C++ new/delete accounting after report destruction; private commit also recorded independently"},{"firstTenMaximumPrivateAfterRelease",early},{"lastPrivateAfterRelease",last},{"samples",rows},{"status",pass?"PASS":"FAIL"}};
 std::ofstream out(fs::path(argv[2]),std::ios::binary);out<<report.dump(2)<<"\n";std::cout<<report.dump(2)<<"\n";return pass?0:1;
}
