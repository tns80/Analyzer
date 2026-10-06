#pragma once
// Private transport codec; never part of the normalized/public value boundary.
#include <nlohmann/json.hpp>
#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace analyzer::trace::wire {
using Json=nlohmann::json;
inline Json decode(std::string_view bytes) {
    if(bytes.empty() || bytes.size()>1024*1024)throw std::runtime_error("PROTOCOL_ERROR: frame length");
    try {
        std::vector<std::set<std::string>> keys;
        return Json::parse(bytes,[&](int depth,Json::parse_event_t event,Json& value) {
            // All fixed message shapes are shallow. Bound malformed nesting
            // before constructing/destroying an adversarial recursive tree.
            if(depth>64)throw std::runtime_error("PROTOCOL_ERROR: unsupported message nesting");
            if(event==Json::parse_event_t::object_start)keys.emplace_back();
            if(event==Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
                throw std::runtime_error("PROTOCOL_ERROR: duplicate object key");
            if(event==Json::parse_event_t::object_end)keys.pop_back();
            return true;
        });
    } catch(const Json::exception&) {
        // No raw script/frame/payload excerpt in the normalized error message.
        throw std::runtime_error("PROTOCOL_ERROR: invalid UTF8/JSON");
    }
}
inline void envelope(const Json& frame,const std::string& session,const std::string& nonce,std::uint64_t previous) {
    if(!frame.is_object() || frame.size()!=6 || !frame.contains("protocolVersion") ||
        !frame.at("protocolVersion").is_number_unsigned() || frame.at("protocolVersion")!=1 ||
        !frame.contains("sessionId") || frame.at("sessionId")!=session ||
        !frame.contains("nonce") || frame.at("nonce")!=nonce ||
        !frame.contains("batchSequence") || !frame.at("batchSequence").is_number_unsigned() ||
        previous==std::numeric_limits<std::uint64_t>::max() || frame.at("batchSequence").get<std::uint64_t>()!=previous+1 ||
        !frame.contains("opcode") || !frame.at("opcode").is_string() ||
        !frame.contains("body") || !frame.at("body").is_object())
        throw std::runtime_error("PROTOCOL_ERROR: invalid envelope/sequence");
}
}
