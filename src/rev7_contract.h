#pragma once
#include "rev6_contract.h"
#include <array>
namespace analyzer::rev7 {
inline constexpr unsigned revision=7;
inline constexpr std::uint64_t mappingBytes=65536,queueSlots=256,slotBytes=96,maxEvents=1024,additionBytes=8388608,terminalReserve=16384;
inline constexpr const char* profileId="v05-win32-tz-2";
inline constexpr std::array<const char*,10> apis={
 "GetLocalTime",
 "GetTimeZoneInformation",
 "GetDynamicTimeZoneInformation",
 "SystemTimeToTzSpecificLocalTime",
 "GetTimeZoneInformationForYear",
 "SystemTimeToTzSpecificLocalTimeEx",
 "TzSpecificLocalTimeToSystemTime",
 "TzSpecificLocalTimeToSystemTimeEx",
 "FileTimeToLocalFileTime",
 "LocalFileTimeToFileTime"
};
inline constexpr bool apiHasTimezoneArgument(std::uint64_t apiId){return apiId>=3&&apiId<=7;}
using Request=rev6::Request;
using ExitFacts=rev6::ExitFacts;
Json emptyObservation(const char* status="not_run");
Json unresolvedCaller(const char* reason="ADDRESS_NOT_IN_OBSERVED_MODULES");
std::string evidenceId(const Json& fact);
Json backendDescriptor(std::string buildId,std::string dllSha256);
Json processEvidence(const Json& observation);
Json apiEvidence(const Json& observation,const Json& event);
int exitCode(const ExitFacts&,bool behavioralGap);
void projectReport(Result&,const Request&,Json observation=emptyObservation(),bool backendEligible=false,const ExitFacts& facts={});
void validateReport(const Json&);
void validateAnyReport(const Json&,const Json* prior=nullptr);
std::uint64_t behavioralAdditionsBytes(const Json&);
std::string serializeReport(const Json&);
}
