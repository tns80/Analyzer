#include <windows.h>
extern "C" __declspec(dllexport) __declspec(noinline) void __cdecl TraceCaller(SYSTEMTIME* value) {
    GetLocalTime(value);
    volatile WORD observedYear=value->wYear; // No shared write across fixture threads; also prevents a tail jump.
    (void)observedYear;
}
