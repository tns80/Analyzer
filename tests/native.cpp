#include <windows.h>
int main(){
#ifdef WITH_TIMEZONE
 SYSTEMTIME value{};GetLocalTime(&value);return value.wYear?0:1;
#else
 return 0;
#endif
}
