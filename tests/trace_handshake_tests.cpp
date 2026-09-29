#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_identity_handshake.h"
using namespace analyzer::trace;
TEST_CASE("PB-007 TR-019 TEST_SEAM production handshake predicate rejects mismatched fields before resolve") {
    TargetIdentity expected{"p:42:134351448216572250",42,"134351448216572250","C:\\controlled\\trace_fixture.exe",Architecture::x64,"r:"+std::string(64,'a')};
    const std::string nonce(32,'b');
    AgentSelfIdentity actual{42,expected.creationTimeTicks,expected.path,"x64",nonce};
    CHECK(matchesAgentIdentity(expected,nonce,actual));
    SUBCASE("nonce"){actual.nonce[0]='a';}
    SUBCASE("creation tick changes beyond Number precision"){actual.creationTimeTicks="134351448216572251";}
    SUBCASE("architecture"){actual.architecture="x86";}
    SUBCASE("path"){actual.path="C:\\different\\trace_fixture.exe";}
    SUBCASE("PID"){actual.pid=43;}
    SUBCASE("malformed UTF8"){actual.path=std::string(1,static_cast<char>(0xff));}
    SUBCASE("embedded NUL"){actual.path+='\0';}
    SUBCASE("overlong path"){actual.path=std::string(8193,'a');}
    CHECK_FALSE(matchesAgentIdentity(expected,nonce,actual));
}
TEST_CASE("PB-007 TEST_SEAM Windows ordinal path comparison and actual architecture") {
    TargetIdentity expected{"p:7:123",7,"123","C:\\Controlled\\Trace_Fixture.exe",Architecture::x86,"r:"+std::string(64,'a')};
    const std::string nonce(32,'c');
    AgentSelfIdentity self{7,"123","c:\\controlled\\trace_fixture.EXE","x86",nonce};
    CHECK(matchesAgentIdentity(expected,nonce,self));
    expected.runtimeArchitecture=Architecture::unsupported;
    CHECK_FALSE(matchesAgentIdentity(expected,nonce,self));
}
