// Diagnostic only, never linked into product/bring-up host. Queries own handles.
#define wmain originalHostMain
#include "../../../../tests/trace_bringup_host.cpp"
#undef wmain
#include <winternl.h>
Json inventory() {
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);
    const auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryObject"));
    check(query!=nullptr,"NtQueryObject unavailable");
    Json values=Json::array();
    // Bounded diagnostic scan of this process's small handle table only.
    // Compare coverage with GetProcessHandleCount; never use guessed handles to mutate objects.
    for(std::uintptr_t value=4;value<65536;value+=4) {
        const auto handle=reinterpret_cast<HANDLE>(value);DWORD flags=0;
        if(!GetHandleInformation(handle,&flags))continue;
        alignas(void*) unsigned char buffer[4096]{};ULONG length=0;
        const auto status=query(handle,2,buffer,sizeof(buffer),&length);
        check(status>=0,"own object-type query failed");
        const auto name=reinterpret_cast<const UNICODE_STRING*>(buffer);
        values.push_back({{"handle",value},{"type",utf8(std::wstring(name->Buffer,name->Length/sizeof(wchar_t)))}});
    }
    return {{"reported",resources(GetCurrentProcess())},{"enumerated",values.size()},{"objects",values},
        {"limitations","Own candidate handle values below 65536; coverage is reported, not assumed complete. Type query only; no name query or handle closure."}};
}
int wmain(int argc,wchar_t** argv) {
    if(argc<5)return 2;
    const std::filesystem::path evidence(argv[4]);std::filesystem::create_directories(evidence);
    Json record{{"realAttach","NOT_RUN"},{"before",inventory()}};
    for(unsigned cycle=1;cycle<=2;++cycle) {
        const auto status=sessionRun(5,argv,evidence/("cycle-"+std::to_string(cycle)),false,false,true);
        record["after"+std::to_string(cycle)]=inventory();save(evidence/"own-handles.json",record);
        if(status)return status;
    }
    return 0;
}
