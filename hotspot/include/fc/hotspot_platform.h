#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fc::hotspot {

// All identifiers are canonical, lower-case Windows adapter GUIDs without braces.
// The two ports below also form the boundary for offline simulation.
enum class Error {
    none, invalid_input, busy, access_denied, unavailable, no_profile, unsupported,
    radio_failed, configure_failed, start_failed, stop_failed, timeout, sharing_query,
    adapter_query, tun_missing, tun_untrusted, hotspot_busy, sharing_busy, unstable,
    topology_mismatch, lost_uplink, ownership_lost, restore_conflict, not_running,
    cancelled, internal, forwarding_denied
};
struct Status {
    Error error = Error::none;
    std::int64_t native_code = 0; // HRESULT, Win32 or operation status. Never free-form exception text.
    bool ok() const noexcept { return error == Error::none; }
};
template<class T> struct Result {
    Status status;
    T value{};
    bool ok() const noexcept { return status.ok(); }
};

enum class Band { automatic, ghz2_4, ghz5, ghz6, unknown };
enum class Capability { unknown, enabled, hardware, policy, permission, operator_limit, other };
enum class Power { unknown, off, starting, on, stopping };
struct AccessPoint {
    std::string ssid, passphrase; // UTF-8, confidential. Never copy into public state or logs.
    Band band = Band::automatic;
    bool operator==(const AccessPoint&) const = default;
};
struct Client {
    std::string mac;
    std::vector<std::string> addresses;
    bool operator==(const Client&) const = default;
};
struct RadioInfo {
    std::string uplink;
    Capability capability = Capability::unknown;
    Power power = Power::unknown;
    unsigned max_clients = 0;
    unsigned client_count = 0;
    std::vector<Client> clients;
    bool clients_available = false;
    bool band_selection = false;
};
struct Adapter {
    std::string id, name;
    std::uint32_t index = 0, if_type = 0;
    bool up = false;
    bool physical = false;
    bool tunnel = false; // A software tunnel candidate, never proof of ownership by mihomo.
    bool wifi = false;   // Includes a virtual Wi-Fi Direct private interface.
    std::vector<std::string> ipv4;
    std::uint64_t luid = 0;
    std::vector<std::uint8_t> ipv4_prefix; // Same order as ipv4. Never infer a missing prefix.
};
struct Network {
    std::vector<Adapter> adapters;
    std::vector<std::string> shared_public, shared_private;
};

class Radio {
public:
    virtual ~Radio() = default;
    // Only inspect("") may use the default upstream. Never fall back when an ID is supplied.
    virtual Result<RadioInfo> inspect(std::string_view uplink) = 0;
    virtual Result<AccessPoint> read_ap(std::string_view uplink) = 0;
    virtual Status configure(std::string_view uplink, const AccessPoint& ap) = 0;
    // A timed-out or throwing start may still complete. In that case stop()
    // must wait or report timeout until ownership is known, and never stop a foreign AP.
    virtual Status start(std::string_view uplink) = 0;
    virtual Status stop(std::string_view uplink) = 0;
};
class Sharing {
public:
    virtual ~Sharing() = default;
    // Read-only. A partial ICS enumeration MUST NOT be reported as an empty topology.
    virtual Result<Network> snapshot() = 0;
};

} // namespace fc::hotspot
