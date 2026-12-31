#include <fc/network_preview.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>

namespace fc::network::preview {
namespace {
using namespace std::chrono_literals;
constexpr std::uint64_t uplink_luid = 1001;
constexpr std::uint64_t tun_luid = 1002;

// NetworkLock serializes access. Retain only an in-memory plan, never open WFP.
class MemoryFirewall final : public strict::Firewall {
    bool armed_ = false;
    std::optional<strict::Plan> plan_;

public:
    strict::Result<bool> present() override { return {{}, armed_}; }
    strict::Status ensure_base() override {
        armed_ = true;
        return {};
    }
    strict::Status close() override {
        plan_.reset();
        return {};
    }
    strict::Status install(const strict::Plan& plan) override {
        if (!armed_) return {strict::Error::not_armed};
        if (plan.permits.empty()) return {strict::Error::invalid_policy};
        plan_ = plan;
        return {};
    }
    strict::Status audit() override {
        return armed_ ? strict::Status{} : strict::Status{strict::Error::verify_failed};
    }
    strict::Status remove_base() override {
        if (plan_) return {strict::Error::busy};
        armed_ = false;
        return {};
    }
};

class SimulatedRuntime final : public Runtime {
    std::shared_ptr<Controls> controls_;
    std::shared_ptr<strict::NetworkLock> lock_;
    mutable std::mutex mutex_;
    mutable std::optional<Tunnel> tunnel_;
    std::uint64_t next_instance_ = 0;
    std::uint64_t generation_ = 0;
    bool needs_tun_ = false;
    bool running_ = true; // The existing preview starts with a simulated local proxy.
    bool closing_ = false;
    std::condition_variable changed_;
    std::thread worker_;

    // Invalidate a lost instance even if the same synthetic NIC returns.
    const std::optional<Tunnel>& observed() const {
        if (!controls_->hotspot->tunnel_ready) tunnel_.reset();
        return tunnel_;
    }

    void renew() {
        std::unique_lock guard(mutex_);
        while (!closing_) {
            changed_.wait(guard, [this] { return closing_ || generation_ != 0; });
            if (closing_) break;
            const auto current = generation_;
            if (changed_.wait_for(guard, 100ms, [&] { return closing_ || current != generation_; })) continue;
            // Silence lets NetworkLock's independent watchdog expire the lease.
            // An explicit negative observation blocks immediately instead.
            const auto proof = strict::Health{true, true, !needs_tun_ || observed().has_value(),
                                              controls_->proxy_available.load()};
            const auto state = controls_->send_heartbeats ? lock_->heartbeat(current, proof)
                                                          : lock_->snapshot();
            if (state.generation != current || !state.online()) generation_ = 0;
        }
    }

public:
    SimulatedRuntime(std::shared_ptr<Controls> controls, std::shared_ptr<strict::NetworkLock> lock)
        : controls_(std::move(controls)), lock_(std::move(lock)) {}
    ~SimulatedRuntime() override {
        {
            std::lock_guard guard(mutex_);
            closing_ = true;
        }
        changed_.notify_one();
        if (worker_.joinable()) worker_.join();
    }

    std::optional<Tunnel> tunnel() const override {
        std::lock_guard guard(mutex_);
        return observed();
    }

    std::optional<bool> core_running() const override {
        std::lock_guard guard(mutex_);
        return running_;
    }

    bool apply(const Transition& change) override {
        if (change.core == CoreAction::reload) return false;
        std::lock_guard guard(mutex_);
        if (observed() != change.expected) return false;
        if (change.core == CoreAction::stop) {
            running_ = false;
            generation_ = 0;
            needs_tun_ = false;
            tunnel_.reset();
            changed_.notify_one();
            return true;
        }
        if (!running_ && !change.tun && change.core == CoreAction::update) return true;
        if (!running_ && change.keep_blocked) return false;
        if ((change.core == CoreAction::start || change.core == CoreAction::restart) &&
            !controls_->proxy_available) return false;
        if (change.tun != tunnel_.has_value() && controls_->fail_tun_switch) return false;
        if (change.tun && !controls_->hotspot->tunnel_ready) return false;
        if (change.tun && !tunnel_ && !controls_->proxy_available) return false;

        std::optional<Tunnel> next;
        if (change.tun) {
            if (tunnel_ && change.core != CoreAction::restart) next = tunnel_;
            else next = Tunnel{hotspot::preview::tunnel, tun_luid, ++next_instance_};
        }
        std::uint64_t generation = 0;
        const auto blocked = lock_->snapshot();
        if ((change.protection || change.keep_blocked) && !blocked.blocked()) return false;
        // A tunnel change after proof loss must not re-open an earlier session,
        // even if the simulated proxy became available in the meantime.
        if (change.protection && !change.keep_blocked && controls_->proxy_available &&
            controls_->send_heartbeats) {
            if (!worker_.joinable()) worker_ = std::thread([this] { renew(); });
            // A syntax-only path and a documentation IP, consumed exclusively by
            // the memory firewall. Neither an executable nor a socket is opened.
            strict::Policy policy;
            policy.core_path = L"C:\\FC-Preview\\simulated.exe";
            policy.uplink_luid = uplink_luid;
            policy.tun_luid = next ? next->luid : 0;
            policy.first_hops = {{"192.0.2.15", 443}};
            const auto start = lock_->begin(blocked.generation, policy);
            if (start.phase != strict::Phase::connecting || !start.reason.ok()) return false;
            const strict::Health proof{true, true, !next || controls_->hotspot->tunnel_ready,
                                       controls_->proxy_available.load()};
            const auto state = lock_->heartbeat(start.generation, proof);
            if (!state.online() || state.generation != start.generation) return false;
            generation = state.generation;
        }
        // Only the controller can disable protection. Failure above leaves the
        // prior runtime observation intact and never removes the base block.
        tunnel_ = std::move(next);
        running_ = true;
        needs_tun_ = change.tun;
        generation_ = generation;
        changed_.notify_one();
        return true;
    }
};
} // namespace

std::unique_ptr<Controller> make_controller(std::shared_ptr<Controls> controls) {
    if (!controls) controls = std::make_shared<Controls>();
    auto lock = std::make_shared<strict::NetworkLock>(std::make_unique<MemoryFirewall>(), 3s);
    auto runtime = std::make_shared<SimulatedRuntime>(controls, lock);
    return std::make_unique<Controller>(lock, runtime,
        [controls](hotspot::TunGuard guard, std::shared_ptr<hotspot::ForwardGuard> forward) {
            return hotspot::preview::make_service(controls->hotspot, std::move(forward),
                [controls, guard = std::move(guard)](std::string_view id) {
                    return controls->proxy_available && guard && guard(id);
                });
        });
}

} // namespace fc::network::preview
