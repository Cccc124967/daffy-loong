#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace fc::strict {

enum class Error {
    none, invalid_policy, access_denied, unavailable, conflict, wfp_open,
    wfp_transaction, wfp_read, wfp_write, wfp_remove, verify_failed, internal,
    not_armed, busy, proxy_failed, stale, app_identity, interface_lost, revoked, weak_host,
    hotspot_mismatch, hotspot_busy
};
struct Status {
    Error error = Error::none;
    std::uint32_t native_code = 0;
    bool ok() const noexcept { return error == Error::none; }
};
template<class T> struct Result {
    Status status;
    T value{};
    bool ok() const noexcept { return status.ok(); }
};

// Wire transport used by the first hop, independent of the payload and the
// protocol selected in the editor. Authorize TCP and UDP separately.
enum class Transport : std::uint8_t { tcp = 6, udp = 17 };
struct ProxyEndpoint {
    std::string ip;
    std::uint16_t port = 0;
    Transport transport = Transport::tcp;
    bool operator==(const ProxyEndpoint&) const = default;
};
bool valid_peer(const ProxyEndpoint&) noexcept;
const char* describe(Error) noexcept;

} // namespace fc::strict
