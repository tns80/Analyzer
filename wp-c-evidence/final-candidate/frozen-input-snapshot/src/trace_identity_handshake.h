#pragma once
// Private backend self-handshake comparison. This does not acquire an identity
// or lease; expected values always come from the existing Observer lease.
#include "trace_backend.h"
#include <windows.h>

namespace analyzer::trace {
struct AgentSelfIdentity {
    std::uint32_t pid = 0;
    std::string creationTimeTicks, path, architecture, nonce;
};
inline bool handshakePathEqual(const std::string& a, const std::string& b) {
    const auto convert=[](const std::string& text) {
        if (text.empty() || text.size()>8192 || text.find('\0')!=std::string::npos) return std::wstring{};
        const auto size=static_cast<int>(text.size());
        const int length=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),size,nullptr,0);
        if (!length)return std::wstring{};
        std::wstring result(length,L'\0');
        if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),size,result.data(),length))return std::wstring{};
        return result;
    };
    const auto x=convert(a),y=convert(b);
    return !x.empty() && !y.empty() && CompareStringOrdinal(x.c_str(),static_cast<int>(x.size()),y.c_str(),static_cast<int>(y.size()),TRUE)==CSTR_EQUAL;
}
inline bool matchesAgentIdentity(const TargetIdentity& expected,const std::string& nonce,const AgentSelfIdentity& self) {
    const auto arch=expected.runtimeArchitecture==Architecture::x64?"x64":expected.runtimeArchitecture==Architecture::x86?"x86":"unsupported";
    return expected.pid!=0 && expected.pid==self.pid && !expected.creationTimeTicks.empty() &&
        expected.creationTimeTicks==self.creationTimeTicks && arch!=std::string("unsupported") && arch==self.architecture &&
        nonce.size()==32 && nonce==self.nonce && handshakePathEqual(expected.path,self.path);
}
}
