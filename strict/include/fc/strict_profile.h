#pragma once

#include <fc/network_lock.h>
#include <mihomo_profile.h>
#include <map>
#include <optional>

namespace fc::strict {

// Private, in-memory inputs from the trusted launcher. Bind every emitted node
// (including each alias in a route) by its stable Node.id AND exact server/port.
// A SOCKS5 placeholder may acquire its actual protocol here. No raw YAML options.
struct RuntimeNode {
    std::string server;
    std::uint16_t port = 0;
    std::string protocol; // socks5, http, https, vless, trojan, ss, hysteria2
    std::string username, password, uuid, cipher;
    std::optional<bool> tls; // Defaults on for VLESS, mandatory for HTTPS/Trojan/Hysteria2.
    std::string sni;
    std::string network; // empty uses protocol default, or tcp/ws/grpc for VLESS/Trojan
    std::string ws_path, ws_host, grpc_service;
    bool udp = false; // Explicit payload opt-in. Never authorizes a physical UDP endpoint.
    // Optional trusted address for a domain used as a physical first hop.
    // Still requires a matching independent IP + port + transport grant.
    std::string pinned_ip;
};
using RuntimeNodes = std::map<std::string, RuntimeNode>;

// As with StrictProfile, only the trusted launcher may consume yaml. It can
// contain credentials. Neither overload accepts configuration text or emits
// controller, secret or TUN settings. The no-table overload is for demos only.
struct NormalProfile {
    std::string yaml, error;
    bool ok() const noexcept { return error.empty() && !yaml.empty(); }
};
[[nodiscard]] NormalProfile make_normal_profile(const mihomo::Profile& source,
                                                const RuntimeNodes& runtime);
[[nodiscard]] NormalProfile make_normal_profile(const mihomo::Profile& source);

// The copy is for display and inspection. The generated YAML is confidential:
// pass it in memory to the isolated core only. Do not log, persist, or display it.
struct StrictProfile {
    mihomo::Profile profile;
    std::vector<ProxyEndpoint> first_hops;
    std::string yaml;
    std::string error;
    bool application_udp = false;
    std::string probe_target; // Display name of the concrete outbound selected by FC-DNS.
    bool ok() const noexcept { return error.empty() && !yaml.empty() && !first_hops.empty(); }
};

// authorized must come from the trusted launcher, independently of the profile.
// Apply the WFP policy for first_hops before starting a fresh, isolated core.
// No lookup, connection, config write or change to the source profile occurs.
[[nodiscard]] StrictProfile make_strict_profile(const mihomo::Profile& source,
                                                const std::vector<ProxyEndpoint>& authorized);
// Omitting the table preserves credential-free, TCP-only SOCKS5 demo behavior.
// A supplied table is authoritative. Missing bindings always fail closed.
[[nodiscard]] StrictProfile make_strict_profile(const mihomo::Profile& source,
                                                const std::vector<ProxyEndpoint>& authorized,
                                                const RuntimeNodes& runtime);

struct Preparation {
    Snapshot state;
    StrictProfile config;
    bool ready() const noexcept {
        return state.phase == Phase::connecting && state.reason.ok() &&
               state.enforcement.ok() && config.ok();
    }
};

// Explicit user activation or reconnection only. Closes any old session first.
// policy.first_hops is a trusted ceiling. Only the generated subset is installed.
[[nodiscard]] Preparation arm_profile(NetworkLock& lock, const mihomo::Profile& source,
                                      const Policy& policy);
[[nodiscard]] Preparation arm_profile(NetworkLock& lock, const mihomo::Profile& source,
                                      const Policy& policy, const RuntimeNodes& runtime);

} // namespace fc::strict
