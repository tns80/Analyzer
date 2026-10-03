# Ready AV causal review

Original focused01 FAIL and UNKNOWN_NO_STACK record remain immutable. Exact build08 Ready-only replay also exited0xC0000005. Separately instrumented same-core diagnostic captured allocator stack at ordinal0: Ready map construction failure -> SessionModel exception discard -> ReportAdmission Plan{} sentinel allocation -> noexcept termination -> doctest fatal-message string allocation -> recursive termination -> AV. Installed VS DIA resolves these actual addresses against the exact diagnostic PDB; diagnostic is not acceptance.

Fix only the newly introduced N9 receipt ownership: nullable prepared Plan, reset/destruction without reconstruction; allocations remain in preview before model mutation. Preserve current shared semantics. The binding test sequence is invalid: initial hook failure cannot follow successful coverage. Split no-window install failure from valid coverage then interruption/stop; do not relax validator.
