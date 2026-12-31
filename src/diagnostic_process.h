#pragma once
#include <functional>
#include <string>
#include <string_view>

namespace fc::diag {
// One request, one bounded response. The callback runs on the diagnostics
// worker while the child owns its socket. Returning false cancels the child.
std::string exchange(std::string_view request, const std::function<bool()>& tick);
} // namespace fc::diag
