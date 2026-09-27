#include <windows.h>
extern "C" __declspec(dllexport) int fixture_identity(){return 42;}
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
