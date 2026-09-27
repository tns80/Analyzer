#include <windows.h>
#include <string>
int wmain(){
 wchar_t path[32768]{};DWORD n=GetModuleFileNameW(nullptr,path,32768);if(!n||n>=32768)return 2;
 std::wstring name(path,n);name=name.substr(0,name.find_last_of(L"\\/")+1)+L"canary.marker";
 HANDLE h=CreateFileW(name.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE)return 3;
 const char marker[]="CONTROLLED_CANARY_EXECUTED";DWORD written=0;BOOL ok=WriteFile(h,marker,sizeof(marker)-1,&written,nullptr);CloseHandle(h);return ok&&written==sizeof(marker)-1?0:4;
}
