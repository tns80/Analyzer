#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <cstdint>
static FILE* logFile=nullptr;
static unsigned long long creation=0;
static unsigned long long ticks(){LARGE_INTEGER q{};QueryPerformanceCounter(&q);return q.QuadPart;}
static void log(const char* phase,unsigned ordinal=0){fprintf(logFile,"{\"phase\":\"%s\",\"pid\":%lu,\"tid\":%lu,\"creationTimeTicks\":\"%llu\",\"qpcTicks\":\"%llu\",\"ordinal\":%u}\n",phase,GetCurrentProcessId(),GetCurrentThreadId(),creation,ticks(),ordinal);fflush(logFile);}
int wmain(int argc,wchar_t** argv){
 if(argc!=5)return 90;
 if(_wfopen_s(&logFile,argv[4],L"wb")||!logFile)return 91;
 FILETIME c{},e{},k{},u{};if(!GetProcessTimes(GetCurrentProcess(),&c,&e,&k,&u))return 92;
 creation=(static_cast<unsigned long long>(c.dwHighDateTime)<<32)|c.dwLowDateTime;log("entry");
 if(!wcscmp(argv[1],L"early")){log("exiting");fclose(logFile);return 0;}
 HANDLE go=OpenEventW(SYNCHRONIZE,FALSE,argv[2]),end=OpenEventW(SYNCHRONIZE,FALSE,argv[3]);if(!go||!end)return 93;
 if(WaitForSingleObject(go,30000)!=WAIT_OBJECT_0)return 94;log("go");
 const char text[]="WPD target stdout/stderr isolation probe\n";DWORD written=0;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),text,sizeof(text)-1,&written,nullptr);WriteFile(GetStdHandle(STD_ERROR_HANDLE),text,sizeof(text)-1,&written,nullptr);
 unsigned count=!wcscmp(argv[1],L"zero")?0:!wcscmp(argv[1],L"partial")?65:!wcscmp(argv[1],L"limit")?1024:1;
 unsigned interval=count==1024?8:count==65?5:0;
 LARGE_INTEGER frequency{};QueryPerformanceFrequency(&frequency);auto next=ticks();
 HANDLE timer=interval?CreateWaitableTimerExW(nullptr,nullptr,0x2,TIMER_ALL_ACCESS):nullptr;if(interval&&!timer)return 95;
 for(unsigned i=1;i<=count;++i){
  if(i>1&&interval){next+=static_cast<unsigned long long>(frequency.QuadPart)*interval/1000;auto now=ticks();if(next>now){LARGE_INTEGER due{};due.QuadPart=-static_cast<LONGLONG>((next-now)*10000000/frequency.QuadPart);if(!SetWaitableTimer(timer,&due,0,nullptr,nullptr,FALSE)||WaitForSingleObject(timer,1000)!=WAIT_OBJECT_0)return 96;}}
  log("called",i);SYSTEMTIME output{};GetLocalTime(&output);log("returned",i);
 }
 if(timer)CloseHandle(timer);
 if(!wcscmp(argv[1],L"controlled")){log("await_controlled_end");WaitForSingleObject(end,30000);return 97;}
 if(WaitForSingleObject(end,15000)!=WAIT_OBJECT_0)return 98;
 log("exiting");CloseHandle(go);CloseHandle(end);fclose(logFile);return 0;
}
