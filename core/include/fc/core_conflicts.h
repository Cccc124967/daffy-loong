#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fc::core::conflict {

struct Endpoint {
    std::string address;
    std::uint16_t port = 0;
    bool operator==(const Endpoint&) const = default;
};

struct Proxy {
    bool manual = false, remote = false, malformed = false, pac = false, autodetect = false;
    std::vector<Endpoint> local;
    bool operator==(const Proxy&) const = default;
};

Proxy parse_proxy(std::wstring_view manual, bool pac, bool autodetect);

enum class Protocol { tcp, udp };

struct Binding {
    Protocol protocol = Protocol::tcp;
    Endpoint local;
    std::uint32_t pid = 0;
    std::string process;
    bool operator==(const Binding&) const = default;
};

struct Target {
    std::uint16_t mixed_port = 0, controller_port = 0;
    std::string bind_address;
    bool allow_lan = false, tun = false, protection = false, ipv6 = false;
    std::uint64_t uplink_luid = 0, own_tun_luid = 0;
    std::uint32_t own_pid = 0;
    bool running = false, after_stop = false;
    // The desktop checks other proxy clients when first preparing a listener.
    // Socket ownership and route checks are independent of this flag.
    bool inspect_proxy = true;
    // Additional loopback-only sockets requested by a managed YAML.
    std::vector<std::uint16_t> extra_tcp, extra_udp;
    // Desktop LAN replaces the native TCP+UDP mixed socket with ACL-checked
    // TCP listeners. A specific interface also needs a local TCP endpoint.
    bool lan_tcp_only = false;
    bool operator==(const Target&) const = default;
};

struct Routes {
    bool known = false, dns_known = false;
    bool foreign_tun = false, ambiguous = false, uplink_mismatch = false, own_tun_missing = false;
    bool local_dns = false, tunnel_dns = false;
    bool operator==(const Routes&) const = default;
};

struct Observation {
    bool tcp_known = false, udp_known = false, proxy_known = false;
    Proxy proxy;
    std::vector<Binding> bindings;
    Routes routes;
};

enum class Issue {
    invalid_target, tcp_unknown, udp_unknown, mixed_busy, controller_busy,
    listener_missing, unexpected_bind, proxy_unknown, proxy_malformed, proxy_remote,
    proxy_local, proxy_stale, proxy_controller, pac, autodetect, routes_unknown,
    foreign_tun, competing_route, uplink_mismatch, own_tun_missing,
    dns_unknown, local_dns, tunnel_dns, proxy_loop
};
enum class Level { notice, warning, blocked };
struct Finding {
    Issue issue;
    Level level;
    Binding binding{}; // Relevant local endpoint and optional owner. No remote host or PAC URL.
    bool operator==(const Finding&) const = default;
};
enum class Decision { clear, warn, confirm, block };
struct Report {
    Decision decision = Decision::clear;
    std::vector<Finding> findings;
    std::uint16_t suggested_mixed = 0, suggested_controller = 0;
    bool operator==(const Report&) const = default;
};

// Pure. Port suggestions are candidates, never reservations.
Report analyze(const Target&, const Observation&);
// Only for a directly dialled first hop. Never resolves a hostname.
bool points_to_listener(const Target&, std::string_view host, std::uint16_t port, Protocol);
const char* describe(Issue) noexcept;

} // namespace fc::core::conflict
