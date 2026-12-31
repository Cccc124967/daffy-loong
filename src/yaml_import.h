#pragma once

#include "mihomo_profile.h"
#include <array>
#include <cstddef>
#include <optional>
#include <string_view>

namespace fc::mihomo {

inline constexpr std::size_t max_import_bytes = 8 * 1024 * 1024;

struct FormCoverage {
    bool extended = false;
    // General, DNS, nodes, groups and rules. A locked section displays its
    // source, never the fallback values used to validate unrelated forms.
    std::array<bool, 5> text_only{};
    bool operator==(const FormCoverage&) const = default;
};
struct ImportResult {
    Profile profile;
    std::string error;
    int line = 0;
    FormCoverage coverage;
    bool ok() const { return error.empty(); }
};

// The original document is authoritative. A projection with extended=true
// must never be sent to the core or serialized as the complete configuration.
ImportResult import_yaml(std::string_view source, const Profile& base);
std::optional<std::string> patch_yaml(std::string_view source, const Profile& base,
                                      const Profile& next, const FormCoverage& coverage);
std::string yaml_section(std::string_view source, int tab);

} // namespace fc::mihomo
