#pragma once
#include "rev10_contract.h"
#include <array>
namespace analyzer::rev11 {
inline constexpr unsigned revision=11;
inline constexpr std::uint64_t mappingBytes=262144,queueSlots=256,regQueueSlots=128,slotBytes=96,regSlotBytes=256,maxEvents=1024,maxRegEvents=1024,maxProcesses=64,maxModuleLoads=256,additionBytes=8388608,terminalReserve=32768;
inline constexpr const char* profileId="v11-win32-tz-6";
inline constexpr std::array<const char*,12> coreApis={
 "GetLocalTime",
 "GetTimeZoneInformation",
 "GetDynamicTimeZoneInformation",
 "SystemTimeToTzSpecificLocalTime",
 "GetTimeZoneInformationForYear",
 "SystemTimeToTzSpecificLocalTimeEx",
 "TzSpecificLocalTimeToSystemTime",
 "TzSpecificLocalTimeToSystemTimeEx",
 "FileTimeToLocalFileTime",
 "LocalFileTimeToFileTime",
 "EnumDynamicTimeZoneInformation",
 "GetDynamicTimeZoneInformationEffectiveYears"
};
inline constexpr std::array<const char*,9> extendedApis={
 "RtlQueryTimeZoneInformation",
 "_tzset",
 "_localtime64_s",
 "_localtime64",
 "_localtime32_s",
 "_mktime64",
 "_get_timezone",
 "_get_daylight",
 "_get_dstbias"
};
inline constexpr std::array<const char*,21> allApis={
 "GetLocalTime",
 "GetTimeZoneInformation",
 "GetDynamicTimeZoneInformation",
 "SystemTimeToTzSpecificLocalTime",
 "GetTimeZoneInformationForYear",
 "SystemTimeToTzSpecificLocalTimeEx",
 "TzSpecificLocalTimeToSystemTime",
 "TzSpecificLocalTimeToSystemTimeEx",
 "FileTimeToLocalFileTime",
 "LocalFileTimeToFileTime",
 "EnumDynamicTimeZoneInformation",
 "GetDynamicTimeZoneInformationEffectiveYears",
 "RtlQueryTimeZoneInformation",
 "_tzset",
 "_localtime64_s",
 "_localtime64",
 "_localtime32_s",
 "_mktime64",
 "_get_timezone",
 "_get_daylight",
 "_get_dstbias"
};
inline constexpr std::array<const char*,9> regApis={
 "RegOpenKeyExW",
 "RegOpenKeyExA",
 "RegQueryValueExW",
 "RegQueryValueExA",
 "RegGetValueW",
 "RegGetValueA",
 "NtOpenKey",
 "NtOpenKeyEx",
 "NtQueryValueKey"
};
inline constexpr bool apiHasTimezoneArgument(std::uint64_t apiId){return apiId>=3&&apiId<=7;}
using Request=rev6::Request;
using ExitFacts=rev6::ExitFacts;
Json emptyObservation(const char* status="not_run");
Json unresolvedCaller(const char* reason="ADDRESS_NOT_IN_OBSERVED_MODULES");
std::string evidenceId(const Json& fact);
Json backendDescriptor(std::string buildId,std::string dllSha256,std::string architecture="x64");
Json processEvidence(const Json& observation,const Json& proc);
Json processEvidence(const Json& observation);
Json moduleLoadEvidence(const Json& observation,const Json& ml);
Json apiEvidence(const Json& observation,const Json& event);
Json registryEvidence(const Json& observation,const Json& event);
int exitCode(const ExitFacts&,bool behavioralGap);
void projectReport(Result&,const Request&,Json observation=emptyObservation(),bool backendEligible=false,const ExitFacts& facts={});
void validateReport(const Json&);
void validateAnyReport(const Json&,const Json* prior=nullptr);
std::uint64_t behavioralAdditionsBytes(const Json&);
std::string serializeReport(const Json&);
}
