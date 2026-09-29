#include <windows.h>
static volatile WORD observedYear=0;
extern "C" __declspec(dllexport) __declspec(noinline) void __cdecl TraceCaller(SYSTEMTIME* value) {
    GetLocalTime(value);
    observedYear=value->wYear; // Prevent a tail jump: immediate return address remains in this DLL.
}
