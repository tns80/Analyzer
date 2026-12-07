#pragma once
#include "core.h"
#include <string>
namespace analyzer::v10 {
std::string escapeHtml(const std::string& input);
std::string renderMarkdown(const Json& report);
std::string renderHtml(const Json& report);
void writeTextOutput(const std::wstring& requestedPath,const std::string& content);
}
