// TEST ONLY: include byte-identical frozen production source; never linked into final Analyzer.
#include <windows.h>
#include <detours.h>
#include <iostream>
#include <memory>
#include <string>
static unsigned actualCreateCalls=0;
static BOOL WINAPI countedCreate(LPCWSTR a,LPWSTR c,LPSECURITY_ATTRIBUTES p,LPSECURITY_ATTRIBUTES t,BOOL i,DWORD f,LPVOID e,LPCWSTR d,LPSTARTUPINFOW s,LPPROCESS_INFORMATION x){++actualCreateCalls;return CreateProcessW(a,c,p,t,i,f,e,d,s,x);}
// Only the harness launch dependency is substituted to leave READY unset; no production fallback.
static BOOL WINAPI uninstrumentedReadyRoot(LPCWSTR a,LPWSTR c,LPSECURITY_ATTRIBUTES p,LPSECURITY_ATTRIBUTES t,BOOL i,DWORD f,LPVOID e,LPCWSTR d,LPSTARTUPINFOW s,LPPROCESS_INFORMATION x,LPCSTR,PDETOUR_CREATE_PROCESS_ROUTINEW callback){return callback(a,c,p,t,i,f,e,d,s,x);}
#define CreateProcessW countedCreate
#define DetourCreateProcessWithDllExW uninstrumentedReadyRoot
#include "../../src/m1_run.cpp"
#undef DetourCreateProcessWithDllExW
#undef CreateProcessW
static unsigned checks=0;
static void must(bool v,const char* reason){++checks;if(!v)throw std::runtime_error(reason);}
int wmain(int argc,wchar_t** argv){using namespace analyzer;using namespace analyzer::m1;
 try{
  if(argc==2&&!wcscmp(argv[1],L"components")){
   auto s=std::make_unique<Shared>();s->gate=1;s->expectedPid=42;s->creation=123;s->window=1;recordEntry(s.get());auto e=s->slots[0];must(validSlot(e,*s,0,1),"valid event");
   auto bad=e;bad.pid++;must(!validSlot(bad,*s,0,1),"wrong PID accepted");bad=e;bad.creation++;must(!validSlot(bad,*s,0,1),"wrong creation accepted");bad=e;bad.nonce[0]++;must(!validSlot(bad,*s,0,1),"wrong session accepted");bad=e;bad.sequence++;must(!validSlot(bad,*s,0,1),"bad sequence accepted");bad=e;bad.window++;must(!validSlot(bad,*s,0,1),"wrong window accepted");
   s->count=256;recordEntry(s.get());must(read64(&s->queueLoss)==1&&read64(&s->droppedKnown)==1,"queue-full accounting");s->count=0;s->lock=1;recordEntry(s.get());must(read64(&s->contentionLoss)==1&&read64(&s->droppedKnown)==2&&read32(&s->inflight)==0,"contention accounting");
   must(sizeof(Slot)==96&&mappingBytes==65536&&queueSlots==256,"wire budgets");must(rev6::additionBytes==8388608&&rev6::terminalReserve==16384&&rev6::maxEvents==1024,"report budgets");
   LaunchPolicy policy;policy.requests=1;current=&policy;PROCESS_INFORMATION pi{};STARTUPINFOW si{};wchar_t cmd[]=L"rundll32 helper-equivalent";SetLastError(0);BOOL ok=createOne(L"C:\\Windows\\System32\\rundll32.exe",cmd,nullptr,nullptr,FALSE,CREATE_SUSPENDED,nullptr,nullptr,&si,&pi);DWORD error=GetLastError();current=nullptr;
   must(!ok&&error==ERROR_ACCESS_DENIED&&policy.helperRejected==1&&policy.requests==2&&actualCreateCalls==0,"helper callback rejection");must(policy.process.h==INVALID_HANDLE_VALUE&&policy.thread.h==INVALID_HANDLE_VALUE,"helper ownership");
   std::cout<<Json{{"result","PASS"},{"assertions",checks},{"helperError",error},{"helperRejected",policy.helperRejected},{"CreateProcessCalls",actualCreateCalls},{"mappingBytes",mappingBytes},{"slotBytes",sizeof(Slot)},{"queueSlots",queueSlots},{"terminalReserve",rev6::terminalReserve}}.dump()<<"\n";return 0;
  }
  if(argc==5&&!wcscmp(argv[1],L"ready")){
   auto suffix=std::to_wstring(GetCurrentProcessId());auto gn=L"Local\\WPDReadyGo"+suffix,en=L"Local\\WPDReadyEnd"+suffix;Handle go(CreateEventW(nullptr,TRUE,FALSE,gn.c_str())),end(CreateEventW(nullptr,TRUE,FALSE,en.c_str()));must(go.h&&end.h,"events");
   Options o;o.exe=argv[2];o.endTarget=true;o.arguments={L"zero",gn,en,argv[3]};auto start=GetTickCount64();auto result=run(o,[]{return false;},[](const Json& v){std::cerr<<v.dump()<<"\n";});auto elapsed=GetTickCount64()-start;
   auto b=result.report.at("behavioralObservation");must(result.exitCode==8&&elapsed>=5000,"actual READY timeout");must(b["window"]["ready"]==false&&b["events"].empty()&&b["cleanup"]["targetExited"]==true&&b["cleanup"]["resourcesReleased"]==true,"READY truth/cleanup");
   auto bytes=rev6::serializeReport(result.report);FILE* file=nullptr;if(_wfopen_s(&file,argv[4],L"wb")||!file)return 3;fwrite(bytes.data(),1,bytes.size(),file);fclose(file);
   std::cout<<Json{{"result","PASS"},{"code",result.exitCode},{"elapsedMs",elapsed},{"assertions",checks},{"CreateProcessCalls",actualCreateCalls},{"sourceIdenticalReadyLogic",true},{"testOnlyLaunchDependencySubstitution",true}}.dump()<<"\n";return 0;
  }
  return 2;
 }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
