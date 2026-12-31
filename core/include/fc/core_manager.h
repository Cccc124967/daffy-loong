#pragma once

#include "client_yaml.h"
#include <fc/core_logs.h>
#include <fc/core_platform.h>
#include <fc/core_trace.h>
#include <fc/core_update.h>
#include <fc/network_control.h>
#include <fc/strict_profile.h>
#include <atomic>
#include <ctime>

namespace fc::core {

// A short-lived launch copy, returned by the trusted desktop compiler.
// No application preferences or editor YAML are modified.
struct ProtectedHome {
    std::string yaml, probe_target;
    std::vector<strict::ProxyEndpoint> first_hops;
    std::uint64_t uplink = 0;
    bool allow_direct = false;
};
using ProtectHome = std::function<ProtectedHome(const mihomo::ClientYaml&, bool smart, std::uint32_t pid)>;

// Trusted host inputs. No search path, shell arguments or controller address.
struct Options {
    std::wstring executable, home;
    std::uint16_t controller_port = 0;
    std::string probe_url; // Explicit HTTPS endpoint returning 204. Required only for strict sessions.
    std::chrono::milliseconds startup{4500}, request{1200}, shutdown{3000}, interval{1500};
    std::shared_ptr<const update::Catalog> catalog; // Either a managed catalog or a fixed executable.
    bool collect_metrics = true;
    bool independent_proxy = false; // Never inherit a system proxy pointing at the proposed listener.
    // Only an already running, explicitly attached desktop session may
    // continue using its own Windows proxy across an in-place reload.
    std::shared_ptr<std::atomic<std::uint64_t>> system_proxy_instance;
    // Prepare the desktop runtime directory on the network worker and test
    // private Home payloads with the pinned binary before a cold start.
    bool precheck_home = false;
    std::shared_ptr<LogInbox> logs; // Opt-in desktop event receiver.
    ProtectHome protect_home;
    std::shared_ptr<std::atomic_bool> trace_enabled; // Opt in while viewing connections or probing.
};

struct Settings {
    mihomo::Profile profile;
    strict::RuntimeNodes nodes; // Each node and relay hop in a typed profile needs a binding.
    std::uint64_t uplink_luid = 0;
    std::vector<strict::ProxyEndpoint> authorized; // Independent strict-mode ceiling.
    // Nonzero only for an explicit edit of a live instance. A delayed
    // reload or restart must not turn into a fresh start if that instance has exited.
    std::uint64_t replace_instance = 0;
    // The independent desktop may supply a compiled document instead of
    // typed node bindings. Its source and launch body remain private.
    std::shared_ptr<const mihomo::ClientYaml> client_yaml;
    // The active version was never committed to disk. Do not send it again
    // if restoring the committed document itself fails.
    bool restoring = false;
};

enum class Phase { stopped, starting, running, stopping, failed, cleanup_required };
struct Assessment {
    std::uint64_t id = 0, settings_revision = 0;
    conflict::Target target;
    conflict::Report report;
    std::time_t sampled = 0;
    bool diagnostic = false;
};
// The last observation can outlive its process. In particular, a failed
// restart must not relabel a previous stop report with the new target.
struct ObservationContext {
    conflict::Target target;
    std::uint64_t settings_revision = 0, instance = 0;
    std::time_t sampled = 0;
};
// Only a monitor failure of an admitted session sets this record. Keep the
// original identity and mode through cleanup, until the next launch.
struct LifecycleFault {
    std::uint64_t instance = 0, applied = 0;
    Error error = Error::none;
    bool was_tun = false, tunnel_lost = false;
};
struct Snapshot {
    std::uint64_t revision = 0, staged = 0, applied = 0, instance = 0;
    // Retain the verified revision even if this child exits between the
    // worker's acknowledgment and the desktop's file commit.
    std::uint64_t last_verified = 0;
    Phase phase = Phase::stopped;
    Status result, cleanup;
    std::uint32_t pid = 0;
    std::optional<std::uint32_t> exit_code;
    std::string version;
    std::string managed_version; // Compare with the installed selection to show a pending switch.
    bool protection = false; // Mode of this child. Check NetworkLock for actual enforcement.
    std::uint64_t generation = 0;
    std::optional<network::Tunnel> tun;
    bool tun_known = true;
    std::optional<std::uint32_t> delay_ms;
    std::optional<Assessment> preflight; // Proposed settings, independent of live health.
    std::optional<conflict::Report> observed; // Owned session or most recent explicit stop.
    ObservationContext observed_context;
    std::optional<Metrics> metrics;
    std::optional<std::uint64_t> working_set; // Child RSS in bytes, independent of controller replies.
    std::shared_ptr<const TraceFrame> trace; // Only the latest opted-in sample.
    LifecycleFault last_fault;
};
const char* describe(Error) noexcept;

// Inject into exactly one network::Controller sharing the same NetworkLock.
// No automatic startup or restart. Never pass a Platform or raw secrets to UI code.
class Manager final : public network::Runtime {
public:
    Manager(Options, std::shared_ptr<strict::NetworkLock>, std::unique_ptr<Platform>);
    ~Manager() override;
    Manager(const Manager&) = delete;
    Manager& operator=(const Manager&) = delete;

    // Pure validation and staging. A live edit requires an explicit reload or restart.
    Status stage(Settings);
    Snapshot snapshot() const;
    std::optional<network::Tunnel> tunnel() const override;
    std::optional<bool> core_running() const override;

private:
    bool prepare_protection(bool, std::unique_ptr<network::RestartGuard>&) override;
    bool prepare_change(const network::Transition&, std::unique_ptr<network::RestartGuard>&) override;
    bool diagnose(bool tun, bool protection) override;
    bool apply(const network::Transition&) override;
    bool check_core() override;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fc::core
