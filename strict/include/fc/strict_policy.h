#pragma once

#include <fc/strict.h>
#include <array>
#include <optional>
#include <string_view>

namespace fc::strict {

enum class Layer { connect, accept, transport, packet, forward };
enum class Family { ipv4, ipv6 };
enum class Match { loopback, tunnel, peer, forward_out, forward_return, service, control, direct };

// A permit is a single conjunction. Unmatched traffic hits the base block at
// each layer. Peer addresses are network-order bytes, ports in host order.
struct Permit {
    Layer layer = Layer::connect;
    Family family = Family::ipv4;
    Match match = Match::loopback;
    std::uint64_t luid = 0;
    std::array<std::uint8_t, 16> address{};
    std::uint16_t port = 0;
    Transport transport = Transport::tcp;
    std::uint64_t destination_luid = 0;
    std::uint32_t source_index = 0, destination_index = 0;
    std::uint8_t prefix = 0;
    std::uint16_t local_port = 0;
    std::uint16_t last_port = 0; // Inclusive remote range end. Only for smart DIRECT permits.
    bool operator==(const Permit&) const = default;
};

struct Policy {
    std::wstring core_path;        // Full local executable path from the trusted core launcher.
    std::uint64_t uplink_luid = 0; // Bound physical egress.
    std::uint64_t tun_luid = 0;    // Zero without create_tun selects local-proxy-only mode.
    std::vector<ProxyEndpoint> first_hops;
    bool create_tun = false;       // Require bind_tunnel() before authorizing the full plan.
    std::uint16_t controller_port = 0; // Optional TCP control channel during the handshake only.
    // Only a trusted compiler retaining explicitly authorized DIRECT rules may
    // opt in. WFP checks the image and uplink. The core checks the split rules.
    bool allow_direct = false;
};

struct HotspotPath {
    std::uint64_t tun_luid = 0, private_luid = 0;
    std::uint32_t tun_index = 0, private_index = 0;
    std::string gateway;
    std::uint8_t prefix = 0;
    bool operator==(const HotspotPath&) const = default;
};

struct Plan {
    std::wstring core_path;
    std::vector<Permit> permits;
    std::optional<HotspotPath> hotspot;
    bool allow_direct = false;
    bool operator==(const Plan&) const = default;
};

Result<Plan> compile(const Policy& policy);
// Derive a handshake from a successfully compiled online plan. A zero port
// keeps the original peer-only behavior. A control-only session needs a port.
Plan handshake_plan(const Plan& full, std::uint16_t controller_port);
Result<Plan> control_plan(std::wstring_view path, std::uint16_t port);

// Rebuild and compare the entire plan before trusting any interface binding.
// Only the exact control-only plan can succeed with no uplink.
struct PlanLinks {
    std::uint64_t uplink_luid = 0, tun_luid = 0;
};
Result<PlanLinks> verified_links(const Plan& input);
bool private_subnet(std::uint32_t network, std::uint8_t prefix) noexcept;
Result<Plan> with_hotspot(const Plan& online, const HotspotPath& path);

} // namespace fc::strict
