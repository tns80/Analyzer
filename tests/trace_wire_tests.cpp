#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "trace_wire.h"
using namespace analyzer::trace;
namespace {
wire::Json frame() { return {{"protocolVersion",1u},{"sessionId","session"},{"nonce",std::string(32,'a')},{"batchSequence",1u},{"opcode","describe"},{"body",wire::Json::object()}}; }
void validate(const wire::Json& f,std::uint64_t previous=0) { wire::envelope(wire::decode(f.dump()),"session",std::string(32,'a'),previous); }
}
TEST_CASE("TR-035 strict private envelope and monotonic sequence") {
    auto f=frame();CHECK_NOTHROW(validate(f));
    SUBCASE("nonce"){f["nonce"]=std::string(32,'b');}
    SUBCASE("session"){f["sessionId"]="other";}
    SUBCASE("version"){f["protocolVersion"]=2u;}
    SUBCASE("extra field"){f["extra"]=0;}
    SUBCASE("missing field"){f.erase("body");}
    SUBCASE("body shape"){f["body"]=wire::Json::array();}
    SUBCASE("opcode type"){f["opcode"]=1;}
    SUBCASE("gap"){f["batchSequence"]=2u;}
    SUBCASE("zero"){f["batchSequence"]=0u;}
    SUBCASE("negative"){f["batchSequence"]=-1;}
    SUBCASE("fraction"){f["batchSequence"]=1.5;}
    SUBCASE("duplicate"){CHECK_THROWS_WITH(validate(f,1),"PROTOCOL_ERROR: invalid envelope/sequence");return;}
    SUBCASE("backward"){CHECK_THROWS_WITH(validate(f,2),"PROTOCOL_ERROR: invalid envelope/sequence");return;}
    SUBCASE("overflow"){CHECK_THROWS_WITH(validate(f,UINT64_MAX),"PROTOCOL_ERROR: invalid envelope/sequence");return;}
    CHECK_THROWS_WITH(validate(f),"PROTOCOL_ERROR: invalid envelope/sequence");
}
TEST_CASE("TR-035 invalid wire bytes are bounded and never echoed") {
    CHECK_THROWS_WITH(wire::decode(""),"PROTOCOL_ERROR: frame length");
    CHECK_THROWS_WITH(wire::decode(std::string(1024*1024+1,'x')),"PROTOCOL_ERROR: frame length");
    for(const auto& bytes:std::vector<std::string>{"{private_script_secret",std::string("{\"x\":\"")+static_cast<char>(static_cast<unsigned char>(255))+"\"}"})
        CHECK_THROWS_WITH(wire::decode(bytes),"PROTOCOL_ERROR: invalid UTF8/JSON");
    CHECK_THROWS_WITH(wire::decode("{\"x\":1,\"x\":2}"),"PROTOCOL_ERROR: duplicate object key");
    CHECK_THROWS_WITH(wire::decode("{\"x\":{\"y\":1,\"y\":2}}"),"PROTOCOL_ERROR: duplicate object key");
    CHECK_NOTHROW(wire::decode("[{\"x\":1},{\"x\":2}]"));
    CHECK_THROWS_WITH(wire::decode(std::string(128,'[')+"0"+std::string(128,']')),"PROTOCOL_ERROR: unsupported message nesting");
}
