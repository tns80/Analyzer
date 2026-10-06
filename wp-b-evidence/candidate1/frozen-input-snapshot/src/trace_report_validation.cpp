#include "trace_report_validation.h"
#include <charconv>
#include <chrono>
#include <set>

namespace analyzer::trace {
namespace {
void require(bool condition,const char* reason) {
    if(!condition)throw std::invalid_argument(reason);
}
template<class T> Json optionalValue(const std::optional<T>& value) {
    return value?Json(*value):Json(nullptr);
}
}
bool reportUtc(std::string_view text) {
    // RFC3339 Gregorian calendar/UTC grammar. No current-clock lookup, offset
    // guessing or date conversion; strings remain the actual recorded values.
    if(text.size()<20 || text[4]!='-' || text[7]!='-' ||
       (text[10]!='T' && text[10]!='t') || text[13]!=':' || text[16]!=':')return false;
    const auto number=[&](std::size_t start,std::size_t length) {
        unsigned value=0;
        for(std::size_t i=start;i<start+length;++i) {
            if(text[i]<'0' || text[i]>'9')return -1;
            value=value*10+static_cast<unsigned>(text[i]-'0');
        }
        return static_cast<int>(value);
    };
    const int y=number(0,4),m=number(5,2),d=number(8,2);
    const int h=number(11,2),minute=number(14,2),s=number(17,2);
    if(y<0 || m<1 || m>12 || d<1 || h<0 || h>23 || minute<0 || minute>59 || s<0 || s>60)return false;
    const std::chrono::year_month_day date{std::chrono::year(y),std::chrono::month(static_cast<unsigned>(m)),std::chrono::day(static_cast<unsigned>(d))};
    if(!date.ok())return false;
    // A potential UTC leap-second label can only occur at a month end23:59.
    // Grammar does not assert that a leap was announced; fact provenance is
    // checked separately against the existing model rather than a guessed end.
    if(s==60 && (h!=23 || minute!=59 || std::chrono::year_month_day{std::chrono::sys_days(date)+std::chrono::days(1)}.day()!=std::chrono::day(1)))return false;
    std::size_t end=19;
    if(text[end]=='.') {
        const auto start=++end;
        while(end<text.size() && text[end]>='0' && text[end]<='9')++end;
        if(end==start)return false;
    }
    const auto zone=text.substr(end);
    // -00:00 means unknown local offset, not the approved UTC representation.
    return zone=="Z" || zone=="z" || zone=="+00:00";
}
bool reportU64(const Json& value,bool allowZero) {
    if(!value.is_string())return false;
    const auto& text=value.get_ref<const std::string&>();
    std::uint64_t number=0;
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),number);
    return error==std::errc{} && end==text.data()+text.size() && text==std::to_string(number) && (allowZero || number!=0);
}
void reportObject(const Json& value,std::initializer_list<std::string_view> required) {
    require(value.is_object(),"Report object type");
    require(value.size()==required.size(),"Unknown or missing report property");
    for(auto name:required)require(value.contains(std::string(name)),"Missing required report property");
}
void validateReportWindow(const Json& value,const CoverageWindow* actual) {
    reportObject(value,{"activeFrom","activeUntil","sequenceFirst","sequenceLast","complete"});
    require(value.at("activeFrom").is_string() && reportUtc(value.at("activeFrom").get_ref<const std::string&>()),"Invalid UTC activeFrom");
    require(value.at("complete").is_boolean(),"Invalid window complete type");
    const auto& until=value.at("activeUntil");
    require(until.is_null() || (until.is_string() && reportUtc(until.get_ref<const std::string&>())),"Invalid UTC|null activeUntil");
    require(!value.at("complete").get<bool>() || !until.is_null(),"Complete window has no real closing fact");
    const auto& first=value.at("sequenceFirst");const auto& last=value.at("sequenceLast");
    require(first.is_null()==last.is_null(),"Incomplete window sequence pair");
    if(!first.is_null()) {
        require(reportU64(first,false) && reportU64(last,false),"Invalid window sequence");
        const auto& f=first.get_ref<const std::string&>();const auto& l=last.get_ref<const std::string&>();
        require(f.size()<l.size() || (f.size()==l.size() && f<=l),"Reversed window sequence range");
    }
    if(actual) {
        require(value.at("activeFrom")==actual->activeFrom && until==optionalValue(actual->activeUntil) &&
            first==optionalValue(actual->sequenceFirst) && last==optionalValue(actual->sequenceLast) &&
            value.at("complete")==actual->complete,"Window differs from normalized coverage closing facts");
    }
}
bool notObservedWindowEligible(std::span<const CoverageWindow> windows,CleanupStatus cleanup,
    bool knownLoss,bool lossUnknown,bool otherFailure,std::size_t retainedEntries) {
    if(windows.empty() || cleanup!=CleanupStatus::complete || knownLoss || lossUnknown || otherFailure || retainedEntries)return false;
    for(const auto& window:windows)
        if(!window.complete || !window.activeUntil || !reportUtc(window.activeFrom) || !reportUtc(*window.activeUntil))return false;
    return true;
}
}
