#pragma once

#include <fc/hotspot_platform.h>
#include <functional>
#include <memory>
#include <optional>

namespace fc::hotspot {

// Supplying no override uses the existing Windows AP settings. This value is
// never included in a report. Pass a runtime-owned GUID, not an interface name.
struct Request {
    std::string tun_id;
    std::optional<AccessPoint> access_point;
};

struct Discovery {
    Result<RadioInfo> radio;
    Result<Network> network;
};

enum class Phase { idle, starting, sharing, stopping, cleanup_required };
struct Report {
    Phase phase = Phase::idle;
    Status status;           // Operation result or original reason for shutdown.
    Status cleanup;          // Separate result of rollback, if necessary.
    std::string tun_id, private_id, gateway;
    unsigned max_clients = 0, client_count = 0;
    bool clients_available = false;
    std::vector<Client> clients;
    // Safe to retire the TUN only if no start was attempted or this uplink
    // was confirmed Off with a complete idle ICS snapshot. A settings
    // conflict may still be reported separately in cleanup.
    bool stopped_confirmed = true;
    bool ok() const noexcept { return status.ok() && cleanup.ok(); }
    bool active() const noexcept { return phase == Phase::sharing && ok(); }
};

// Queries the owner's current tunnel session. It must reject a stopped or
// replaced core even if Windows reuses an adapter GUID. Missing guard denies start.
using TunGuard = std::function<bool(std::string_view)>;
using Cancelled = std::function<bool()>;
using Pause = std::function<void()>; // One short wait for OS convergence; tests inject a no-op.

struct ForwardPath {
    std::uint64_t tun_luid = 0, private_luid = 0;
    std::uint32_t tun_index = 0, private_index = 0;
    std::string gateway;
    std::uint8_t prefix = 0;
    bool operator==(const ForwardPath&) const = default;
};

// Optional strict forwarding policy. reserve() grants exclusive ownership on
// true only. It must leave no new reservation on rejection or exception.
// revoke() removes permits but keeps the lock reserved. Only release() may
// unreserve it. If teardown cannot be verified, even destruction must leave
// that reservation in place until the owner can establish safe recovery.
class ForwardGuard {
public:
    virtual ~ForwardGuard() = default;
    virtual bool reserve(std::uint64_t tun_luid) = 0;
    virtual bool allow(const ForwardPath&) = 0; // Also renews the exact path during polling.
    virtual void revoke() noexcept = 0;
    virtual void release() noexcept = 0;
};

// Returns an empty string for invalid / nil GUIDs.
std::string adapter_id(std::string_view input);
Status validate(const Request& request);
const char* describe(Error code) noexcept;

// Single-threaded session. Use Service for the thread-safe, monitored UI interface.
class Session final {
public:
    Session(Radio&, Sharing&, TunGuard, Pause = {}, std::shared_ptr<ForwardGuard> = {});
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    Discovery discover(std::string_view uplink = {});
    Report start(const Request&, Cancelled cancelled = {});
    Report poll(Cancelled cancelled = {});
    Report stop();
    const Report& report() const noexcept { return report_; }

private:
    Radio& radio_;
    Sharing& sharing_;
    TunGuard guard_;
    Pause pause_;
    std::shared_ptr<ForwardGuard> forward_;
    ForwardPath path_;
    bool reserved_ = false, revoked_ = false;
    Report report_;
    std::optional<AccessPoint> original_, applied_;
    bool owns_ = false;
    bool dirty_ = false;
    bool started_ = false;
    bool restore_conflict_ = false;

    Status preflight(bool first);
    Status verify(bool settling);
    Status permit(const Cancelled&);
    Status cleanup();
    Status confirm_idle(bool check_sharing);
    void reset(Status cause, Status cleanup_status);
    Report end(Status cause);
};

} // namespace fc::hotspot
