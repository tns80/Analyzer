#pragma once
#include "core.h"
namespace analyzer::v10 {
inline constexpr const char* adapterRulesetVersion="1.0-r1";
inline constexpr const char* adapterRulesetVersionV11="1.1-r1";
Json synthesizeProcessModel(const Json& report);
Json synthesizeRecommendations(const Json& report,const Json& processModel,bool enableV11Rules=false);
}
