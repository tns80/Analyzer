#pragma once
#include "core.h"
namespace analyzer::v10 {
inline constexpr const char* adapterRulesetVersion="1.0-r1";
Json synthesizeProcessModel(const Json& report);
Json synthesizeRecommendations(const Json& report,const Json& processModel);
}
