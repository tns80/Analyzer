#pragma once
#include "core.h"
#include <string>
namespace analyzer::v10 {
Json diffReports(const Json& before,const Json& after);
std::string renderDiffMarkdown(const Json& diff);
}
