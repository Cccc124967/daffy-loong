#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fc::diag {
// Same-machine records between the macOS guard and the desktop/probe.
// No remote addresses, file names or arbitrary process output.
struct Listener {
    std::uint16_t port{};
    std::uint8_t family{}, protocol{};
    std::array<std::uint8_t, 16> address{};
    static constexpr std::uint8_t tcp = 6, udp = 17;
};
static_assert(sizeof(Listener) == 20);
using Listeners = std::vector<Listener>;
inline constexpr std::size_t max_listeners = 4096;

inline std::string encode_listeners(unsigned pid, const Listeners& rows) {
    std::string result = "DL1 " + std::to_string(pid) + " " + std::to_string(rows.size()) + "\n";
    if (!rows.empty()) result.append(reinterpret_cast<const char*>(rows.data()), rows.size() * sizeof(Listener));
    return result;
}

inline std::optional<Listeners> decode_listeners(std::string_view bytes, unsigned pid) {
    const auto end = bytes.find('\n');
    if (!pid || end == bytes.npos || end > 32) return {};
    auto payload = bytes.substr(end + 1);
    auto count = payload.size() / sizeof(Listener);
    if (count > max_listeners || payload.size() % sizeof(Listener) ||
        bytes.substr(0, end) != "DL1 " + std::to_string(pid) + " " + std::to_string(count)) return {};
    Listeners result(count);
    if (count) std::memcpy(result.data(), payload.data(), payload.size());
    for (auto& row : result) {
        if (!row.port || (row.family != 4 && row.family != 6) ||
            (row.protocol != Listener::tcp && row.protocol != Listener::udp)) return {};
        if (row.family == 4)
            for (std::size_t i = 4; i < row.address.size(); ++i) if (row.address[i]) return {};
    }
    return result;
}

// A LAN proxy may additionally bind its interface address, but a specific
// non-loopback address alone cannot serve the desktop's 127.0.0.1 client.
enum class LocalBind { unrelated, exact, shared };
inline LocalBind local_bind(const Listener& row) {
    constexpr std::array<std::uint8_t, 16> local{127, 0, 0, 1};
    constexpr std::array<std::uint8_t, 16> any{};
    constexpr std::array<std::uint8_t, 16> mapped_local{0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1};
    constexpr std::array<std::uint8_t, 16> mapped_any{0,0,0,0,0,0,0,0,0,0,255,255};
    if (row.family == 4 && row.address == local) return LocalBind::exact;
    if ((row.family == 4 && row.address == any) || (row.family == 6 &&
        (row.address == any || row.address == mapped_any || row.address == mapped_local)))
        return LocalBind::shared;
    return LocalBind::unrelated;
}

// Evaluate every relevant row: a competing owner invalidates an earlier hit.
struct LoopbackClaim {
    unsigned pid, port;
    bool lan;
    bool found = false, conflict = false;

    void observe(const Listener& row, unsigned owner) {
        if (row.protocol != Listener::tcp || row.port != port) return;
        const auto bind = local_bind(row);
        if (bind == LocalBind::unrelated) return;
        if (owner != pid || (!lan && bind != LocalBind::exact)) conflict = true;
        else found = true;
    }
    bool valid() const { return pid && port && found && !conflict; }
};

// macOS supplies a complete table scoped to the already verified process.
// The controller and local-only proxy retain their strict, single-bind check.
inline bool loopback_listener(const Listeners& rows, unsigned port, bool lan = false) {
    bool found = false;
    for (const auto& row : rows) {
        if (row.protocol != Listener::tcp || row.port != port) continue;
        const auto bind = local_bind(row);
        if (!lan && bind != LocalBind::exact) return false;
        if (bind != LocalBind::unrelated) found = true;
    }
    return port && found;
}
} // namespace fc::diag
