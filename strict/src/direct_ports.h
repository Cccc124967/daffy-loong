#pragma once

#include <cstdint>

namespace fc::strict::detail {
struct PortRange {
    std::uint16_t first, last;
};

// Do not repeat a WFP condition key to exclude two ports. Those conditions
// can be combined as alternatives. Emit disjoint inclusive ranges instead.
inline constexpr PortRange direct_ports[]{{1, 52}, {54, 852}, {854, 65535}};
} // namespace fc::strict::detail
