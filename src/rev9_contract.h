#pragma once
#include "rev8_contract.h"
#include "recommendations.h"
#include <array>
namespace analyzer::rev9 {
inline constexpr unsigned revision=9;
inline constexpr std::uint64_t mappingBytes=131072,queueSlots=256,regQueueSlots=128,slotBytes=96,regSlotBytes=256,maxEvents=1024,maxRegEvents=1024,maxProcesses=16,additionBytes=8388608,terminalReserve=32768;
inline constexpr const char* profileId="v10-win32-tz-4";
inline constexpr std::array<const char*,10> coreApis=rev8::apis;
inline constexpr std::array<const char*,3> extendedApis={
 "RtlQueryTimeZoneInformation",
 "_tzset",
 "_localtime64_s"
};
inline constexpr std::array<const char*,13> allApis={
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
 "RtlQueryTimeZoneInformation",
 "_tzset",
 "_localtime64_s"
};
inline constexpr std::array<const char*,6> regApis=rev8::regApis;
inline constexpr bool apiHasTimezoneArgument(std::uint64_t apiId){return apiId>=3&&apiId<=7;}
using Request=rev6::Request;
using ExitFacts=rev6::ExitFacts;
Json emptyObservation(const char* status="not_run");
Json unresolvedCaller(const char* reason="ADDRESS_NOT_IN_OBSERVED_MODULES");
std::string evidenceId(const Json& fact);
Json backendDescriptor(std::string buildId,std::string dllSha256,std::string architecture="x64");
Json processEvidence(const Json& observation,const Json& proc);
Json processEvidence(const Json& observation);
Json apiEvidence(const Json& observation,const Json& event);
Json registryEvidence(const Json& observation,const Json& event);
int exitCode(const ExitFacts&,bool behavioralGap);
void projectReport(Result&,const Request&,Json observation=emptyObservation(),bool backendEligible=false,const ExitFacts& facts={});
void validateReport(const Json&);
void validateAnyReport(const Json&,const Json* prior=nullptr);
std::uint64_t behavioralAdditionsBytes(const Json&);
std::string serializeReport(const Json&);
}
