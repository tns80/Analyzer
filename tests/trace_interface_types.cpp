// Compile independently of core.h, Windows, JSON, and any backend dependency.
#include "trace_backend.h"
#include "trace_model.h"
#include <type_traits>
static_assert(std::is_copy_constructible_v<analyzer::trace::BackendNotice>);
static_assert(std::is_copy_constructible_v<analyzer::trace::BindingRegistration>);
static_assert(std::is_trivially_copyable_v<analyzer::trace::SessionHandle>);
static_assert(std::has_virtual_destructor_v<analyzer::trace::ITraceBackend>);
int main() { return std::variant_size_v<analyzer::trace::BackendNotice> == 9 ? 0 : 1; }
