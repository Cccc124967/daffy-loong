#pragma once
#include <fc/strict_policy.h>
#include <chrono>
#include <memory>

namespace fc::strict {

// No method may silently switch to the system proxy or an unfiltered transport.
// close() revokes only temporary permits. remove_base() requires explicit consent.
class Firewall {
public:
    virtual ~Firewall() = default;
    // Read-only and independent of session state. May overlap the watchdog.
    virtual Status preflight(const Policy&) const { return {}; }
    virtual Result<bool> present() = 0;
    virtual Status ensure_base() = 0;
    virtual Status close() = 0;
    virtual Status install(const Plan&) = 0;
    virtual Status audit() = 0;
    virtual Status remove_base() = 0;
};

enum class Phase { unchecked, off, blocked, connecting, online, unconfirmed };
struct Snapshot {
    Phase phase = Phase::unchecked;
    std::uint64_t generation = 0;
    Status reason;      // Why was the last session denied?
    Status enforcement; // Failure here means the system state is unconfirmed.
    bool hotspot_reserved = false; // Unlock interlock, including startup and cleanup.
    bool hotspot_allowed = false;  // Valid only for the current, healthy generation.
    bool tun_pending = false;      // Cannot go online before the trusted runtime binds its TUN.
    std::uint64_t tun_luid = 0;    // Interface actually bound to this generation, zero for local only.
    bool control_only = false;     // Preparing an explicit unlock. Cannot grant proxy or TUN access.
    bool blocked() const noexcept { return phase == Phase::blocked && enforcement.ok(); }
    bool online() const noexcept { return phase == Phase::online && enforcement.ok(); }
};

struct Health {
    bool same_instance = false;
    bool strict_config = false;
    bool route_intact = false;
    bool proxy_reachable = false; // A fresh successful check through the selected proxy.
    bool ready() const noexcept {
        return same_instance && strict_config && route_intact && proxy_reachable;
    }
};

// Thread safe. Call changes on a control thread, not the UI thread.
// Construction never reads or changes the machine's policy. Destruction does
// NOT unlock an armed machine. Only disable() removes this product's base.
class NetworkLock final {
public:
    explicit NetworkLock(std::unique_ptr<Firewall> firewall,
                         std::chrono::milliseconds lease = std::chrono::seconds(5));
    ~NetworkLock();
    NetworkLock(const NetworkLock&) = delete;
    NetworkLock& operator=(const NetworkLock&) = delete;

    // Does not claim ownership, renew a lease, arm or unlock. A successful
    // preflight never substitutes for revalidation during installation.
    Status preflight(const Policy&) const;
    Snapshot inspect(); // Discover a retained lock after an application restart.
    Snapshot arm();     // Install block first. Also serves as an emergency stop.
    // Only the current blocked generation may start a handshake. A concurrent
    // stop, change or unlock invalidates any in-progress configuration build.
    Snapshot begin(std::uint64_t blocked_generation, const Policy&);
    Snapshot begin_control(std::uint64_t blocked_generation, std::wstring_view core, std::uint16_t port);
    Snapshot bind_tunnel(std::uint64_t generation, std::uint64_t tun_luid);
    Snapshot heartbeat(std::uint64_t generation, Health);
    Snapshot trip();    // Immediate failure signal. Never falls back to direct.
    Snapshot disable(); // Explicit user action only.
    Snapshot disable(std::uint64_t expected_generation); // Ignore a stale unlock after a concurrent trip.
    Snapshot snapshot() const;

private:
    friend class HotspotGuard;
    Result<std::uint64_t> reserve_hotspot(std::uint64_t generation, std::uint64_t tun_luid);
    bool allow_hotspot(std::uint64_t token, const HotspotPath&);
    void revoke_hotspot(std::uint64_t token, bool release) noexcept;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#ifdef _WIN32
// Compiled into fc::strict_windows only. Must be called from an authorized host.
std::unique_ptr<Firewall> make_windows_firewall();
// Desktop startup may only need to establish that no product policy exists.
// A present or unreadable policy always requires full verification.
std::unique_ptr<Firewall> make_windows_desktop_firewall();
#endif

} // namespace fc::strict
