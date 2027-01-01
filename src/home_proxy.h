#pragma once

#include "desktop_core.h"
#include "home_runtime.h"
#include "service_route.h"
#include "system_proxy.h"
#include "title_feedback.h"
#include "update_network.h"
#include <chrono>
#include <future>

namespace fc {
#ifdef __APPLE__
inline constexpr bool core_requires_manual_install = true;
#else
inline constexpr bool core_requires_manual_install = false;
#endif

enum class TunServiceResult { ok, cancelled, missing, mismatch, busy, failed };
enum class PreparePhase { preparing, ready, failed, missing_config, invalid_config, missing_core, missing_route, stopped };
using TunServiceProvider = std::function<TunServiceResult(DesktopCore&)>;
void set_tun_service_provider(TunServiceProvider provider);

struct ProxyActivity {
    bool pending = false, mismatch = false;
    PreparePhase prepare = PreparePhase::preparing;
    bool missing_core = false;
    bool checking = false;
    bool operator==(const ProxyActivity&) const = default;
};

// One UI-thread owner, shared by Home, the tray, shortcuts and core management.
// The only platform with write access is SystemProxy, injectable in offline tests.
class HomeProxy {
public:
    HomeProxy(DesktopCore& core, SystemProxy& proxy, ResolveHops resolve,
              std::chrono::steady_clock::duration prepare_timeout = std::chrono::seconds(10),
              std::function<ResolveHops()> snapshot = {})
        : core_(core), system_(proxy), os_(proxy), resolve_(std::move(resolve)), snapshot_(std::move(snapshot)),
          prepare_timeout_(prepare_timeout) {}
    ProxyActivity activity() const {
        const bool checking = os_.busy() && os_job_ == SystemJob::watch;
        return {step_ != Step::idle || (os_.busy() && !checking) || disable_queued_ ||
                    profile_applying_ || tun_switching_, mismatch_, prepare_, missing_core_, checking};
    }
    bool active() const { return os_.busy() ? os_active_ : system_.active(); }
    bool restoring() const { return os_.busy() ? os_restoring_ : system_.restoring(); }
    bool protected_session() const;
    ServiceRoute service_route(const Home& home, const std::vector<Endpoint>& nodes) const;
    // A lock repair can intentionally stop the core. Record the accepted
    // request even if the worker completes before the next UI sample.
    void repairing_lock() { repair_pending_ = core_.network_controller() != nullptr; }
    bool allow_change(const TitleFeedback& feedback) const {
        if (!protected_session()) return true;
        feedback.warning("settings.guard.needStop");
        return false;
    }
    std::optional<bool> take_tun_result() { return std::exchange(tun_result_, {}); }
    // Starts the startup health check without claiming system proxy or TUN.
    void begin_prepare();
    // Returns true when the operation owns the title feedback.
    bool change(const Home& before, DesktopPreview& next, const std::vector<Endpoint>& nodes,
                const TitleFeedback& feedback);
    void poll(const DesktopPreview& session, const std::vector<Endpoint>& nodes, const TitleFeedback& feedback);
    CoreApply begin_profile(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& nodes,
                            bool change_port, bool apply_lan = false);
    void finish_profile(const ConfigDemo* committed);
    const mihomo::RuntimeIssue& profile_issue() const { return issue_; }
    bool stop(const TitleFeedback& feedback);
    UpdateNetworkView update_network() const;
    bool stop_for_update(const TitleFeedback&);
    void poll_update_stop(const TitleFeedback&);
    bool update_stop_failed() const { return update_stop_failed_; }
    void idle_after_update();
    void restore_after_update(bool proxy, bool tun);
    void cancel_update_stop(UpdateNetworkState before);
    void recover(const TitleFeedback& feedback);
    void shutdown() noexcept;
private:
    enum class Step { idle, compiling, attaching, switching, arming_tun, cancelling };
    enum class SystemJob { recover, enable, disable, watch };
    enum class Purpose { startup, attach, change, tun };
    DesktopCore& core_;
    SystemProxy& system_;
    AsyncSystemProxy os_;
    SystemJob os_job_ = SystemJob::recover;
    bool os_active_ = false, os_restoring_ = false, stop_after_disable_ = false;
    bool disable_queued_ = false;
    ResolveHops resolve_;
    std::function<ResolveHops()> snapshot_;
    std::future<HomeDocument> building_;
    // Capture with the resolver snapshot. A failed apply or disk rollback
    // must leave the previous live selection intact.
    struct CheckInputs {
        ServiceBindings bindings;
        ServiceSelection selection;
    };
    CheckInputs compiling_selection_, applied_selection_;
    void capture_selection(const Home&, const std::vector<Endpoint>&, const mihomo::Profile&);
    Purpose purpose_ = Purpose::startup;
    bool compile(const DesktopPreview&, const std::vector<Endpoint>&, int port, Purpose);
    void finish_compile(const DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&);
    void enable(const SpeedRoute&, const TitleFeedback&);
    bool complete_disable(const TitleFeedback&, bool stop_core, const std::string& issue);
    bool poll_system(const TitleFeedback&);
    Step step_ = Step::idle;
    bool queued_ = false, mismatch_ = false, started_ = false, tun_ = false, tun_switching_ = false;
    bool warm_ = false, profile_applying_ = false;
    bool update_stop_ = false, update_stop_failed_ = false;
    std::optional<UpdateNetworkState> resume_, rollback_;
    void resume_poll(const DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&);
    bool repair_pending_ = false;
    PreparePhase prepare_ = PreparePhase::preparing;
    bool missing_core_ = false, submitted_ = false;
    std::optional<SpeedRoute> attaching_;
    int preparing_selection_ = -1;
    std::string preparing_yaml_;
    std::optional<Home> preparing_home_;
    std::chrono::steady_clock::duration prepare_timeout_;
    std::chrono::steady_clock::time_point prepare_deadline_{};
    std::optional<ConfigDemo> plan_;
    std::chrono::steady_clock::time_point next_watch_{};
    void prepare_poll(const DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&);
    void submit(const DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&, bool attaching = false);
    std::future<TunServiceResult> tun_service_;
    std::optional<bool> tun_result_;
    void settle_tun(bool actual);
    void start_tun(const TitleFeedback&);
    void request_tun(const TitleFeedback&);
    bool inputs_changed(const DesktopPreview&) const;
    bool apply_tun(const DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&);
    mihomo::RuntimeIssue issue_;
    void failed(const TitleFeedback&, std::string key, std::string field = {});
    void detach();
    bool disable(const TitleFeedback&, bool stop_core);
};

HomeProxy& home_proxy();
} // namespace fc
