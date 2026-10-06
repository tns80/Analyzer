#pragma once
// Private fixed-asset admission. Build metadata is supplied by the approved
// source-built manifest; there is no runtime path search or download fallback.
#include "trace_worker_client.h"
namespace analyzer::trace::workerclient {
inline void requireFixedWorkerAsset(const std::filesystem::path& binary,const std::string& approvedHash) {
    if(approvedHash.size()!=64 || approvedHash.find_first_not_of("0123456789abcdef")!=std::string::npos)
        throw std::runtime_error("BACKEND_POLICY_REJECTED: approved build metadata missing/invalid");
    std::error_code error;
    if(!std::filesystem::is_regular_file(binary,error) || error)
        throw std::runtime_error("BACKEND_UNAVAILABLE: fixed worker asset unavailable");
    if(digest(binary)!=approvedHash)throw std::runtime_error("BACKEND_POLICY_REJECTED: fixed worker hash mismatch");
}
inline void requireFixedDescriptor(const Json& descriptor) {
    try {
    check(descriptor.at("backend")=="frida" && descriptor.at("version")=="17.18.0" &&
        descriptor.at("policyId")=="analyzer-observe-only-1" && descriptor.at("hostArchitecture")=="x64",
        "BACKEND_POLICY_REJECTED: fixed backend version/policy mismatch");
    }catch(const Json::exception&){throw std::runtime_error("PROTOCOL_ERROR: invalid fixed descriptor fields");}
}
}
