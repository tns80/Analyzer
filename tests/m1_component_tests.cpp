#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "m1_run.h"
#include <shellapi.h>
#include <memory>
using namespace analyzer::m1;
TEST_CASE("fixed POD sizes, wire v2 returnAddress validation, and multi-producer loss accounting"){
 CHECK(sizeof(Slot)==96);CHECK(sizeof(RegSlot)==256);CHECK(sizeof(ProcessRecord)==56);CHECK(sizeof(ModuleSpanSlot)==360);CHECK(sizeof(Shared)<=262144);CHECK(offsetof(Shared,produced)%8==0);CHECK(offsetof(Shared,dllOpenedQpc)%8==0);
 CHECK(std::string(profileId)=="v11-win32-tz-6");CHECK(version==6);CHECK(maxTrackedProcesses==64);CHECK(requiredCoreApiCount==10);CHECK(coreApiCount==12);CHECK(extApiCount==9);CHECK(apiCount==21);CHECK(allApisMask==0x3ffu);CHECK(regApiCount==9);CHECK(allRegApisMask==0x1ffu);
 auto s=std::make_unique<Shared>();s->expectedPid=42;s->creation=123;s->window=1;
 recordEntry(s.get());CHECK(read64(&s->produced)==0);CHECK(read32(&s->inflight)==0);
 InterlockedExchange(&s->gate,1);
 recordEntry(s.get(),0,0,0x7ff612345678ULL);CHECK(s->count==1);CHECK(s->slots[0].sequence==1);
 CHECK(s->slots[0].flags==slotFlagReturnAddress);CHECK(s->slots[0].returnAddress==0x7ff612345678ULL);
 CHECK(validSlot(s->slots[0],*s,0,1));
 auto e=s->slots[0];e.creation++;CHECK_FALSE(validSlot(e,*s,0,1));
 e=s->slots[0];e.nonce[0]++;CHECK_FALSE(validSlot(e,*s,0,1));
 e=s->slots[0];e.length=95;CHECK_FALSE(validSlot(e,*s,0,1));
 e=s->slots[0];e.api=21;CHECK_FALSE(validSlot(e,*s,0,1));
 e=s->slots[0];e.flags=0;CHECK_FALSE(validSlot(e,*s,0,1)); // non-zero returnAddress without flag
 e=s->slots[0];e.returnAddress=0;CHECK_FALSE(validSlot(e,*s,0,1)); // flag set with zero address
 e=s->slots[0];e.pad[0]=1;CHECK_FALSE(validSlot(e,*s,0,1));
 e=s->slots[0];e.reserved[15]=1;CHECK_FALSE(validSlot(e,*s,0,1));
 auto loss=std::make_unique<Shared>();loss->gate=1;loss->count=256;recordEntry(loss.get());
 CHECK(read64(&loss->produced)==1);CHECK(read64(&loss->queueLoss)==1);CHECK(read64(&loss->droppedKnown)==1);CHECK(read64(&loss->nextSequence)==0);CHECK(read32(&loss->inflight)==0);
 loss->count=0;loss->lock=1;recordEntry(loss.get());CHECK(read64(&loss->contentionLoss)==1);CHECK(read64(&loss->droppedKnown)==2);CHECK(read64(&loss->nextSequence)==0);
}
TEST_CASE("one-shot helper policy rejects second request before CreateProcess"){
 LaunchPolicy p;STARTUPINFOW si{};p.application=L"C:\\owned.exe";p.command=L"\"C:\\owned.exe\"";p.cwd=L"C:\\";p.startup=&si;p.flags=CREATE_SUSPENDED;
 auto cmd=p.command;CHECK(p.admit(p.application.c_str(),cmd.data(),nullptr,nullptr,TRUE,p.flags,nullptr,p.cwd.c_str(),&si));
 wchar_t helper[]=L"rundll32";CHECK_FALSE(p.admit(L"C:\\Windows\\System32\\rundll32.exe",helper,nullptr,nullptr,FALSE,CREATE_SUSPENDED,nullptr,nullptr,&si));
 CHECK(p.requests==2);CHECK(p.helperRejected==1);CHECK(p.process.h==INVALID_HANDLE_VALUE);CHECK(p.thread.h==INVALID_HANDLE_VALUE);
}
TEST_CASE("run admission, startup/interactive flags, and Unicode argument quoting"){
 CHECK_THROWS(parseOptions({L"--exe",L"C:\\test.exe"}));
 CHECK_THROWS(parseOptions({L"--exe",L"test.exe",L"--end-target"}));
 CHECK_THROWS(parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--duration-ms",L"99"}));
 CHECK_THROWS(parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--duration-ms",L"10001"}));
 CHECK_THROWS(parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--interactive",L"--duration-ms",L"999"}));
 CHECK_THROWS(parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--interactive",L"--duration-ms",L"300001"}));
 auto o=parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--capture-from-startup",L"--trace-registry",L"--propagate-children",L"--propagate-cross-arch",L"--extended-runtime-apis",L"--format",L"html",L"--",L"space path",L"&"});
 CHECK(o.durationMs==1000);CHECK(o.maxEvents==1024);CHECK(o.captureFromStartup);CHECK(o.traceRegistry);CHECK(o.propagateChildren);CHECK(o.propagateCrossArch);CHECK(o.extendedRuntimeApis);CHECK(o.format=="html");CHECK_FALSE(o.interactive);CHECK(o.arguments.size()==2);
 auto inter=parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--interactive"});
 CHECK(inter.interactive);CHECK(inter.durationMs==60000);CHECK_FALSE(inter.captureFromStartup);
 auto interCustom=parseOptions({L"--exe",L"C:\\test.exe",L"--end-target",L"--interactive",L"--duration-ms",L"120000"});
 CHECK(interCustom.durationMs==120000);
 std::vector<std::wstring>a={L"empty",L"",L"space here",L"a\"b\\",L"\u4e2d\u6587 path",L"&$()"};
 std::wstring line;for(auto& x:a){if(!line.empty())line+=L" ";line+=quoteArgument(x);}int count=0;auto parsed=CommandLineToArgvW(line.c_str(),&count);REQUIRE(parsed);CHECK(count==a.size());for(int i=0;i<count;++i)CHECK(std::wstring(parsed[i])==a[static_cast<std::size_t>(i)]);LocalFree(parsed);
}
