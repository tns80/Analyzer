#include <windows.h>
extern "C" __declspec(dllexport) void WINAPI invokeTzFromDll(){
 SYSTEMTIME st{};TIME_ZONE_INFORMATION tzi{};
 GetLocalTime(&st);
 GetTimeZoneInformation(&tzi);
}
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
