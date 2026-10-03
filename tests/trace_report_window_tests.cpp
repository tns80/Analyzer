// Actual N9 shared validator tests; normalized MODEL INPUTS, no target attach.
#include "trace_tests.cpp"
#include "trace_report_validation.h"
#include <fstream>

TEST_CASE("N9 window approved A-E format closing-fact and independent cleanup cases") {
    std::ifstream input(std::filesystem::path(ANALYZER_SOURCE_DIR)/"tests/data/trace_window_contract_cases.json");
    REQUIRE(bool(input));Json cases=Json::parse(input);
    for(const auto& c:cases.at("windowCases")) {
        INFO(c.at("id").dump());const auto& w=c.at("window");
        CoverageWindow fact;fact.activeFrom=w.at("activeFrom").get<std::string>();
        if(!c.at("actualClosingFact").is_null())fact.activeUntil=c.at("actualClosingFact").get<std::string>();
        if(!w.at("sequenceFirst").is_null())fact.sequenceFirst=w.at("sequenceFirst").get<std::string>();
        if(!w.at("sequenceLast").is_null())fact.sequenceLast=w.at("sequenceLast").get<std::string>();
        fact.complete=w.at("complete").get<bool>();
        if(c.at("expected")=="ACCEPT")CHECK_NOTHROW(validateReportWindow(w,&fact));
        else CHECK_THROWS_AS(validateReportWindow(w,&fact),std::invalid_argument);
    }
    for(const auto& source:cases.at("forbiddenUnknownEndFallbackSources")) {
        INFO(source.dump());CoverageWindow fact{"2026-10-03T00:00:00.000Z",{},{},{},false};
        Json forged={{"activeFrom",fact.activeFrom},{"activeUntil","2026-10-03T00:00:02.000Z"},
            {"sequenceFirst",nullptr},{"sequenceLast",nullptr},{"complete",false}};
        CHECK_NOTHROW(validateReportWindow(forged)); // Shape is not provenance.
        CHECK_THROWS_AS(validateReportWindow(forged,&fact),std::invalid_argument);
    }
}
TEST_CASE("N9 window existing model unknown end cannot be invented or hidden by cleanup") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"window receipt"));
    REQUIRE_FALSE(m.accept(EventBatch{identity().processId,1,{event()}},"first received"));
    m.requestStop(StopReason::cancelled);m.finish(CleanupStatus::complete);
    const auto& fact=m.bindings().at(binding().bindingId).windows.at(0);
    REQUIRE_FALSE(fact.activeUntil);CHECK_FALSE(fact.complete);CHECK(m.status()==SessionStatus::partial);
    Json valid={{"activeFrom",fact.activeFrom},{"activeUntil",nullptr},{"sequenceFirst",nullptr},{"sequenceLast",nullptr},{"complete",false}};
    CHECK_NOTHROW(validateReportWindow(valid,&fact));
    CHECK_FALSE(notObservedWindowEligible(std::span(&fact,1),CleanupStatus::complete,false,false,false,0));
    valid["activeUntil"]="2026-10-03T00:00:02.000Z";
    CHECK_THROWS_AS(validateReportWindow(valid,&fact),std::invalid_argument);
    CHECK(m.events().size()==1);CHECK(m.events()[0].receivedAt=="first received");
}
TEST_CASE("N9 window known closing UTC can remain incomplete and Finding cannot be negative") {
    auto m=model();prepare(m);REQUIRE_FALSE(m.accept(opened(),"open"));
    auto close=opened();close.window.activeUntil="2026-09-28T00:00:01.000Z";
    close.window.complete=false;close.status=BindingStatus::partial;close.reasonCodes={FailureCode::trace_cancelled};
    REQUIRE_FALSE(m.accept(close,"real normalized close"));m.finish(CleanupStatus::unconfirmed);
    const auto& fact=m.bindings().at(binding().bindingId).windows.at(0);
    Json valid={{"activeFrom",fact.activeFrom},{"activeUntil",*fact.activeUntil},{"sequenceFirst",nullptr},{"sequenceLast",nullptr},{"complete",false}};
    CHECK_NOTHROW(validateReportWindow(valid,&fact));CHECK_FALSE(fact.complete);
    CHECK_FALSE(notObservedWindowEligible(std::span(&fact,1),CleanupStatus::complete,false,false,false,0));
    valid["activeUntil"]=nullptr;CHECK_THROWS_AS(validateReportWindow(valid,&fact),std::invalid_argument);
}
TEST_CASE("N9 window complete zero-entry Finding requires every window clean and lossless") {
    const CoverageWindow full{"2026-10-03T00:00:00.000Z","2026-10-03T00:00:01.000Z",{},{},true};
    CHECK(notObservedWindowEligible(std::span(&full,1),CleanupStatus::complete,false,false,false,0));
    CHECK_FALSE(notObservedWindowEligible(std::span(&full,1),CleanupStatus::unconfirmed,false,false,false,0));
    CHECK_FALSE(notObservedWindowEligible(std::span(&full,1),CleanupStatus::complete,true,false,false,0));
    CHECK_FALSE(notObservedWindowEligible(std::span(&full,1),CleanupStatus::complete,false,true,false,0));
    CHECK_FALSE(notObservedWindowEligible(std::span(&full,1),CleanupStatus::complete,false,false,true,0));
    CHECK_FALSE(notObservedWindowEligible(std::span(&full,1),CleanupStatus::complete,false,false,false,1));
    auto partial=full;partial.complete=false;std::array<CoverageWindow,2> windows={full,partial};
    CHECK_FALSE(notObservedWindowEligible(windows,CleanupStatus::complete,false,false,false,0));
}
TEST_CASE("N9 window UTC calendar canonical integer and closed properties negatives") {
    CHECK(reportUtc("2024-02-29T00:00:00Z"));CHECK(reportUtc("2026-10-03t00:00:00.001z"));
    CHECK(reportUtc("2026-10-03T00:00:00+00:00"));CHECK(reportUtc("2016-12-31T23:59:60Z"));
    for(const auto* bad:{"2026-02-29T00:00:00Z","2026-10-03T24:00:00Z","2026-10-03T00:00:00.Z",
        "2026-10-03T00:00:00-00:00","2026-10-03T00:00:00+08:00","2026-10-03T00:00:60Z"})CHECK_FALSE(reportUtc(bad));
    CHECK(reportU64(Json("18446744073709551615")));CHECK_FALSE(reportU64(Json("18446744073709551616")));
    CHECK_FALSE(reportU64(Json(1)));CHECK_FALSE(reportU64(Json(1.0)));CHECK_FALSE(reportU64(Json("01")));
    Json w={{"activeFrom","2026-10-03T00:00:00Z"},{"activeUntil",nullptr},{"sequenceFirst",nullptr},{"sequenceLast",nullptr},{"complete",false}};
    w["fridaRawMessage"]="not a public field";CHECK_THROWS_AS(validateReportWindow(w),std::invalid_argument);
}
