#pragma once

#include <fc/hotspot_service.h>
#include <fc/network_lock.h>
#include <functional>
#include <memory>
#include <optional>

namespace fc::network {

// Identity is supplied by the trusted live runtime. instance must change on
// replacement even when Windows reuses both the GUID and the interface LUID.
struct Tunnel {
    std::string id;
    std::uint64_t luid = 0, instance = 0;
    bool operator==(const Tunnel&) const = default;
};
enum class CoreAction { update, start, stop, restart, cleanup, reload };
struct RestartGuard { virtual ~RestartGuard() = default; };
struct Transition {
    std::optional<Tunnel> expected;
    bool tun = false;
    bool protection = false;
    bool keep_blocked = false; // A previous fault must not reconnect on TUN changes.
    CoreAction core = CoreAction::update;
    std::uint64_t lock_generation = 0;
    std::function<bool()> cancelled; // Valid only during apply(). Never retain it.
    const RestartGuard* restart_guard = nullptr;
    std::uint64_t confirmation = 0;
};

class Runtime {
public:
    virtual ~Runtime() = default;
    // Thread-safe cached observation. nullopt means confirmed off. Throw if
    // unknown. Never wait for the UI, the controller, or the hotspot worker.
    virtual std::optional<Tunnel> tunnel() const = 0;
    // Compare expected with the actual instance before mutating. Preserve
    // system-proxy preferences. Return only after checking the resulting state.
    // Protected transitions start blocked. Use the same NetworkLock for the
    // strict handshake and real health proofs. Never unlock it in apply().
    virtual bool apply(const Transition&) = 0;
    // nullopt for a runtime without explicit lifecycle support. Cached only.
    virtual std::optional<bool> core_running() const { return {}; }
    // Hold the proposed image across AP cleanup and grant revocation. Reject
    // a bad replacement before interrupting a healthy session.
    virtual bool prepare_restart(std::unique_ptr<RestartGuard>&) { return true; }
    virtual bool prepare_change(const Transition& t, std::unique_ptr<RestartGuard>& guard) {
        return t.core != CoreAction::restart || prepare_restart(guard);
    }
    // Desktop runtimes must pin and validate the authorized replacement BEFORE
    // arming the machine-wide lock. Legacy typed backends only support strict.
    virtual bool prepare_protection(bool smart, std::unique_ptr<RestartGuard>&) { return !smart; }
    // Optional read-only preflight on the worker. A completed report can contain blockers.
    virtual bool diagnose(bool, bool) { return false; }
    // Worker only. A negative proof has already revoked this session's grants.
    // Stop sharing before asking the runtime to reap the failed child.
    virtual bool check_core() { return true; }
};

using HotspotFactory = std::function<std::unique_ptr<hotspot::Service>(
    hotspot::TunGuard, std::shared_ptr<hotspot::ForwardGuard>)>;

enum class Operation { none, refresh, tun_on, tun_off, hotspot_on, hotspot_off,
                       protection_on, protection_off, core_start, core_stop, core_restart, diagnose, core_reload, repair };
enum class Error { none, busy, invalid_request, tun_required, tun_unknown, tun_changed,
                   runtime_failed, protection_required, protection_failed, stop_hotspot_first,
                   hotspot_failed, cleanup_failed, internal };
const char* describe(Error) noexcept;

struct Snapshot {
    std::uint64_t revision = 0;
    Operation pending = Operation::none;
    Error result = Error::none;
    bool tun_known = false;
    std::optional<Tunnel> tun;
    std::optional<Tunnel> hotspot_owner;
    bool smart = false;
    bool protection = false; // Independent intent. Check the actual enforcement below.
    std::optional<bool> core_running; // Unknown before refresh or on runtimes without lifecycle support.
    strict::Snapshot lock;
    hotspot::Snapshot hotspot;
    bool ready() const noexcept { return pending == Operation::none; }
    bool sharing() const noexcept;
};

// All mutations run on one worker. Requests enqueue only. Construction and
// snapshot() never touch the machine. Destruction never disables protection.
class Controller final {
public:
    Controller(std::shared_ptr<strict::NetworkLock>, std::shared_ptr<Runtime>, HotspotFactory);
    ~Controller();
    Controller(const Controller&) = delete;
    Controller& operator=(const Controller&) = delete;

    Error request_refresh();
    Error request_diagnose(bool tun, bool protection);
    Error request_core(bool enabled, std::uint64_t confirmation = 0);
    Error request_restart_core(std::uint64_t confirmation = 0);
    // Never start a stopped session or tear down a protection or hotspot binding.
    Error request_reload_core();
    Error request_tun(bool enabled, std::uint64_t confirmation = 0);
    Error request_protection(bool enabled, std::uint64_t confirmation = 0, bool smart = false);
    Error request_repair();
    Error request_hotspot(bool enabled, std::optional<hotspot::AccessPoint> settings = {});
    Snapshot snapshot() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fc::network
