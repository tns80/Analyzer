#pragma once
#include "rev7_contract.h"
#include <array>
namespace analyzer::rev8 {
inline constexpr unsigned revision=8;
inline constexpr std::uint64_t mappingBytes=131072,queueSlots=256,regQueueSlots=128,slotBytes=96,regSlotBytes=256,maxEvents=1024,maxRegEvents=1024,maxProcesses=16,additionBytes=8388608,terminalReserve=32768;
inline constexpr const char* profileId="v06-win32-tz-3";
inline constexpr std::array<const char*,10> apis=rev7::apis;
inline constexpr std::array<const char*,6> regApis={
 "RegOpenKeyExW",
 "RegOpenKeyExA",
 "RegQueryValueExW",
 "RegQueryValueExA",
 "RegGetValueW",
 "RegGetValueA"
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
Json apiEvidence(const Json& observation,const Json& event);
Json registryEvidence(const Json& observation,const Json& event);
int exitCode(const ExitFacts&,bool behavioralGap);
void projectReport(Result&,const Request&,Json observation=emptyObservation(),bool backendEligible=false,const ExitFacts& facts={});
void validateReport(const Json&);
void validateAnyReport(const Json&,const Json* prior=nullptr);
std::uint64_t behavioralAdditionsBytes(const Json&);
std::string serializeReport(const Json&);
}
