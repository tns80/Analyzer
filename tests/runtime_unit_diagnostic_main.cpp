#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#define RUNTIME_DIAG_MAIN
#include "runtime_unit_diagnostics.h"
// Same test body/strict assertions. Only persist actual returned reports.
#define observe(...) runtime_unit_diag::observe(__VA_ARGS__)
#include "runtime_tests.cpp"
