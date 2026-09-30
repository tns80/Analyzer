// Owned, no-entry/no-CRT test DLL. Fixed export; never a timezone API.
#include <windows.h>
extern "C" __declspec(noinline) DWORD WINAPI AnalyzerN5LifecycleProbe() {
    volatile DWORD cookie=0x4e354142;
    return cookie;
}
