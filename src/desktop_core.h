#pragma once
#include "i18n.h"
#include "lan_table.h"
#include "speed.h"

#include <fc/core_host.h>
#include <functional>
#include <mutex>
#include <utility>

namespace fc {

struct ConflictView;
struct ConflictScan;

// The worker may have accepted a protection request before its first lock
// snapshot. The replacement listener is temporarily unavailable in this gap.
inline bool protection_transition(const network::Snapshot& s) {
    using enum network::Operation;
    return s.pending == protection_on || s.pending == protection_off || s.pending == repair;
}

inline bool protection_locked(const network::Snapshot& s) {
    return protection_transition(s) || s.protection ||
           (s.lock.phase != strict::Phase::off && s.lock.phase != strict::Phase::unchecked);
}

struct DesktopCoreView {
    std::string status, detail, address, version;
    bool can_stop = false, busy = false, running = false, error = false;
    bool operator==(const DesktopCoreView&) const = default;
};

// Created lazily on the first explicit start. Test binaries supply an in-memory
// platform and catalog and do not link the native process launcher.
struct DesktopCoreEnvironment {
    std::shared_ptr<const core::update::Catalog> catalog;
    std::wstring home;
    std::unique_ptr<core::Platform> platform;
    network::HotspotFactory hotspot;
    std::unique_ptr<strict::Firewall> firewall;
    core::ProtectHome protect_home;
};

#ifdef _WIN32
void attach_windows_protection(DesktopCoreEnvironment&);
#endif

// Successful submission returns pending. Poll until ready, then finish with
// the result of saving the same document. Poll again if recovery is pending.
enum class CoreApply {
    idle, pending, ready, committed, unavailable, busy, invalid, placeholder,
    conflict, precheck_failed, precheck_timeout, failed, restored, restore_failed, cancelled
};

// The application thread submits commands. Readers on other threads may
// sample the published state, without access to platform handles or secrets.
class DesktopCore {
public:
    static constexpr std::uint16_t controller_port = 17892;
    using Factory = std::function<DesktopCoreEnvironment()>;
    using ImageMissing = std::function<bool()>;
    explicit DesktopCore(Factory factory, ImageMissing missing = {})
        : factory_(std::move(factory)), missing_(std::move(missing)) {}
    ~DesktopCore() { shutdown(); }
    bool start(std::string endpoint);
    bool start_home(std::shared_ptr<const mihomo::ClientYaml> document);
    bool matches_home(const std::shared_ptr<const mihomo::ClientYaml>& document) const;
    // Read the asynchronously inspected inventory without creating a host.
    bool missing_image() const;
    // Prepare a stopped host for a controller-driven start (for example TUN
    // without enabling the system proxy). Does not start or bind anything.
    bool prepare_home(std::shared_ptr<const mihomo::ClientYaml> document);
    // The real native controller, or null before the host has been created.
    network::Controller* network_controller() const;
    // The staged session owns this selection across TUN, protection and
    // profile changes. An updater selection applies on the next fresh start.
    std::optional<core::update::Installed> tun_image() const;
    void proxy_instance(std::uint64_t instance) { proxy_instance_->store(instance); }
    bool owns_system_proxy(std::uint64_t instance) const { return instance && proxy_instance_->load() == instance; }
    core::LogInbox& logs() { return *logs_; }
    void enable_trace(bool on) { trace_enabled_->store(on); }
    bool stop();
    CoreApply begin_apply(const mihomo::Profile& profile);
    CoreApply begin_apply_yaml(std::shared_ptr<const mihomo::ClientYaml> document);
    CoreApply poll_apply();
    CoreApply finish_apply(bool saved);
    std::optional<mihomo::Profile> current_profile() const;
    // Explicit editor action only. Returns the user's input, never launch YAML.
    std::optional<std::string> current_yaml() const;
    void shutdown() noexcept;
    core::Snapshot snapshot() const;
    ConflictView conflicts() const;
    ConflictScan diagnose(std::uint64_t staged, bool tun);
    std::string error_key() const;
    std::string startup_port_conflict() const;
    std::string apply_port_conflict() const {
        std::lock_guard lock(mutex_);
        return apply_port_conflict_;
    }
    std::optional<SpeedRoute> speed_route() const;
    // A manually started SOCKS core has no Home binding. A Home launch
    // requires a match against the inputs of its committed document.
    std::optional<SpeedRoute> service_listener(bool home_matches) const;
    std::optional<LanListener> lan_listener() const;
    bool same_lan(const mihomo::ClientYaml& next) const;
    // The caller also verifies local socket ownership immediately before use.
    std::string proxy_auth(const SpeedRoute& route) const;
    std::shared_ptr<const mihomo::RouteLabels> route_labels(const SpeedRoute& route) const;
    DesktopCoreView view(Language lang) const;
private:
    struct SessionCatalog;
    struct Reload {
        enum class Step { applying, awaiting_save, restoring, restarting, stopping };
        core::Settings candidate;
        std::uint64_t original = 0, revision = 0, recovery_revision = 0, applied_instance = 0;
        Step step = Step::applying;
        bool restart = false;
    };
    bool submit(std::optional<core::Settings> next);
    bool ensure_host();
    CoreApply begin_reload(const mihomo::Profile& profile, std::shared_ptr<const mihomo::ClientYaml> document);
    core::Snapshot read_state() const;
    std::optional<SpeedRoute> speed_route_locked(const core::Snapshot& state) const;
    const core::Settings& loaded(const core::Snapshot& state) const;
    CoreApply restore(const core::Snapshot& state, bool restart = false);
    CoreApply abandon(const core::Snapshot& state);
    CoreApply complete(CoreApply outcome);
    mutable std::mutex mutex_;
    Factory factory_;
    const ImageMissing missing_;
    const std::shared_ptr<core::LogInbox> logs_ = std::make_shared<core::LogInbox>();
    const std::shared_ptr<std::atomic_bool> trace_enabled_ = std::make_shared<std::atomic_bool>(false);
    std::shared_ptr<std::atomic<std::uint64_t>> proxy_instance_ =
        std::make_shared<std::atomic<std::uint64_t>>(0);
    std::unique_ptr<core::Host> host_;
    std::shared_ptr<SessionCatalog> catalog_;
    std::optional<core::Settings> committed_;
    std::optional<Reload> reload_;
    std::string apply_port_conflict_;
    bool cancelled_ = false;
    core::Error local_ = core::Error::none;
};

DesktopCore& desktop_core();

} // namespace fc
