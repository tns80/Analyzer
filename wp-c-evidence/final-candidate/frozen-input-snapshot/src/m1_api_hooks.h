#pragma once
#include "m1_wire.h"
namespace analyzer::m1 {
// Four fixed call paths: record entry metadata only, then preserve the original call.
inline void callGetLocalTime(Shared* s,decltype(&GetLocalTime) original,LPSYSTEMTIME output){
 const DWORD saved=GetLastError();if(s)recordEntry(s,0);SetLastError(saved);original(output);
}
inline DWORD callGetTimeZoneInformation(Shared* s,decltype(&GetTimeZoneInformation) original,LPTIME_ZONE_INFORMATION output){
 const DWORD saved=GetLastError();if(s)recordEntry(s,1);SetLastError(saved);return original(output);
}
inline DWORD callGetDynamicTimeZoneInformation(Shared* s,decltype(&GetDynamicTimeZoneInformation) original,PDYNAMIC_TIME_ZONE_INFORMATION output){
 const DWORD saved=GetLastError();if(s)recordEntry(s,2);SetLastError(saved);return original(output);
}
inline BOOL callSystemTimeToTzSpecificLocalTime(Shared* s,decltype(&SystemTimeToTzSpecificLocalTime) original,const TIME_ZONE_INFORMATION* timezone,const SYSTEMTIME* input,LPSYSTEMTIME output){
 const DWORD saved=GetLastError();if(s)recordEntry(s,3,timezone==nullptr?1:2);SetLastError(saved);return original(timezone,input,output);
}
}
