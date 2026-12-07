#include <windows.h>
#include <ctime>
int wmain(){
 Sleep(60);
 _tzset();
 __time64_t now=_time64(nullptr);
 struct tm localTm{};
 _localtime64_s(&localTm,&now);
 SYSTEMTIME st{};
 GetLocalTime(&st);
 Sleep(60);
 return 0;
}
