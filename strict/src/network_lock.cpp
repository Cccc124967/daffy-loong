#include <fc/network_lock.h>

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace fc::strict {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

template<class F> Status attempt(F&& action) noexcept {
    try { return action(); } catch (...) { return {Error::internal}; }
}
} // namespace

struct NetworkLock::Impl {
    std::unique_ptr<Firewall> fw;
    std::chrono::milliseconds lease;
    std::mutex mutex;
    std::condition_variable wake;
    Snapshot current;
    Plan full;
    std::optional<Policy> awaiting_tun;
    Clock::time_point expires{}, audit_due{};
    Clock::time_point hotspot_expires{};
    std::uint64_t next_token = 0, reservation = 0;
    std::optional<HotspotPath> hotspot;
    bool revoked_path = false;
    bool retry_block = false;
    bool closing = false;
    std::thread monitor;

    Impl(std::unique_ptr<Firewall> backend, std::chrono::milliseconds duration)
        : fw(std::move(backend)), lease(duration) {
        if (!fw || lease < 50ms || lease > 30s) throw std::invalid_argument("Invalid network lock");
        monitor = std::thread([this] { watch(); });
    }
    ~Impl() {
        {
            std::lock_guard lock(mutex);
            closing = true;
        }
        wake.notify_one();
        monitor.join();
        // Even an orderly exit never removes the base. Revoke permissions first.
        attempt([&] { return fw->close(); });
    }

    bool leased() const noexcept {
        return current.phase == Phase::online || current.phase == Phase::connecting;
    }
    Clock::time_point deadline() const noexcept {
        return hotspot ? std::min(expires, hotspot_expires) : expires;
    }
    Result<bool> present() noexcept {
        try { return fw->present(); } catch (...) { return {{Error::internal}}; }
    }
    Snapshot finish(Phase phase, Status reason, Status enforcement = {}) {
        full = {};
        awaiting_tun.reset();
        hotspot.reset();
        revoked_path = true;
        current = {enforcement.ok() ? phase : Phase::unconfirmed,
                   current.generation + 1, reason, enforcement, reservation != 0, false};
        audit_due = Clock::now() + 1s;
        wake.notify_one();
        return current;
    }
    Snapshot block(Status reason) {
        const bool was_armed = leased() || current.blocked() || retry_block;
        const auto revoked = attempt([&] { return fw->close(); });
        const auto base = attempt([&] { return fw->ensure_base(); });
        // Never silently leave a live session on a transient engine error.
        // Do not arm later on an initial permission failure, either.
        retry_block = was_armed || !revoked.ok() || base.ok();
        if (!revoked.ok() || !base.ok())
            return finish(Phase::unconfirmed, reason, revoked.ok() ? base : revoked);
        auto state = present();
        if (!state.ok() || !state.value)
            return finish(Phase::unconfirmed, reason, state.ok() ? Status{Error::verify_failed} : state.status);
        retry_block = false;
        return finish(Phase::blocked, reason);
    }
    Status audit() {
        const auto base = present();
        if (!base.ok()) return base.status;
        if (!base.value) return {Error::verify_failed};
        return attempt([&] { return fw->audit(); });
    }
    void watch() {
        std::unique_lock lock(mutex);
        while (!closing) {
            if (!leased() && !current.blocked() && !retry_block) {
                wake.wait(lock);
                continue;
            }
            const auto now = Clock::now();
            if (leased() && now >= deadline()) {
                block({Error::stale});
                continue;
            }
            if (now >= audit_due) {
                if (retry_block) {
                    block(current.reason);
                    continue;
                }
                auto s = audit();
                if (!s.ok()) block(s);
                audit_due = Clock::now() + 1s;
                continue;
            }
            const auto due = leased() ? std::min(audit_due, deadline()) : audit_due;
            wake.wait_until(lock, due);
        }
    }
};

NetworkLock::NetworkLock(std::unique_ptr<Firewall> firewall, std::chrono::milliseconds lease)
    : impl_(std::make_unique<Impl>(std::move(firewall), lease)) {}
NetworkLock::~NetworkLock() = default;

Snapshot NetworkLock::snapshot() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->current;
}

Status NetworkLock::preflight(const Policy& policy) const {
    // No state changes or lease extension. A slow platform lookup must not
    // hold the watchdog mutex while validating a proposed replacement.
    return attempt([&] {
        if (const auto status = compile(policy).status; !status.ok()) return status;
        return impl_->fw->preflight(policy);
    });
}

Snapshot NetworkLock::inspect() {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (x.retry_block) return x.block(x.current.reason);
    if (x.leased() || x.current.blocked()) {
        if (x.leased() && Clock::now() >= x.deadline()) return x.block({Error::stale});
        const auto result = x.audit();
        if (!result.ok()) return x.block(result);
        return x.current;
    }
    const auto result = x.present();
    if (!result.ok()) return x.finish(Phase::unconfirmed, {}, result.status);
    if (!result.value) return x.finish(Phase::off, {});
    return x.block({}); // Reclaim only a verified retained base, never reopen a previous route.
}

Snapshot NetworkLock::arm() {
    std::lock_guard lock(impl_->mutex);
    return impl_->block({});
}

Snapshot NetworkLock::begin(std::uint64_t blocked_generation, const Policy& binding) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (x.reservation) {
        auto result = x.current;
        result.reason = {Error::hotspot_busy};
        return result;
    }
    if (!x.current.blocked() || x.current.generation != blocked_generation) {
        auto result = x.current;
        result.reason = {x.current.generation == blocked_generation ? Error::not_armed : Error::stale};
        return result;
    }
    try {
        auto next = compile(binding);
        if (!next.ok()) return x.block(next.status);
        if (auto s = x.audit(); !s.ok()) return x.block(s);
        const auto handshake = handshake_plan(next.value, binding.controller_port);
        if (auto s = x.fw->install(handshake); !s.ok()) return x.block(s);
        if (auto s = x.audit(); !s.ok()) return x.block(s);
        x.full = std::move(next.value);
        x.current = {Phase::connecting, x.current.generation + 1, {}, {}};
        x.current.tun_luid = binding.tun_luid;
        if (binding.create_tun) {
            x.awaiting_tun = binding;
            x.current.tun_pending = true;
        }
        x.expires = Clock::now() + x.lease;
        x.wake.notify_one();
        return x.current;
    } catch (...) { return x.block({Error::internal}); }
}

Snapshot NetworkLock::begin_control(std::uint64_t blocked_generation, std::wstring_view core, std::uint16_t port) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (x.reservation || !x.current.blocked() || x.current.generation != blocked_generation) {
        auto result = x.current;
        result.reason = {x.reservation ? Error::hotspot_busy : Error::stale};
        return result;
    }
    try {
        const auto plan = control_plan(core, port);
        if (!plan.ok()) return x.block(plan.status);
        if (auto s = x.audit(); !s.ok()) return x.block(s);
        if (auto s = x.fw->install(plan.value); !s.ok()) return x.block(s);
        if (auto s = x.audit(); !s.ok()) return x.block(s);
        x.current = {Phase::connecting, x.current.generation + 1, {}, {}};
        x.current.control_only = true;
        x.expires = Clock::now() + x.lease;
        x.wake.notify_one();
        return x.current;
    } catch (...) { return x.block({Error::internal}); }
}

Snapshot NetworkLock::bind_tunnel(std::uint64_t generation, std::uint64_t tun_luid) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (generation != x.current.generation || x.current.phase != Phase::connecting) {
        auto result = x.current;
        result.reason = {Error::stale};
        return result;
    }
    if (!x.awaiting_tun || !tun_luid) return x.block({Error::interface_lost});
    if (Clock::now() >= x.expires) return x.block({Error::stale});
    try {
        x.awaiting_tun->create_tun = false;
        x.awaiting_tun->tun_luid = tun_luid;
        auto bound = compile(*x.awaiting_tun);
        if (!bound.ok()) return x.block(bound.status);
        // Do not change WFP or extend the handshake deadline. The first healthy
        // heartbeat will install the full, validated plan and audit both links.
        x.full = std::move(bound.value);
        x.awaiting_tun.reset();
        x.current.tun_pending = false;
        x.current.tun_luid = tun_luid;
        return x.current;
    } catch (...) { return x.block({Error::internal}); }
}

Snapshot NetworkLock::heartbeat(std::uint64_t generation, Health h) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (!x.leased() || generation != x.current.generation) return x.current;
    const auto now = Clock::now();
    if (now >= x.deadline()) return x.block({Error::stale});
    if (!h.ready() || x.current.control_only) return x.block({Error::proxy_failed});
    if (x.awaiting_tun) return x.block({Error::interface_lost});
    if (auto s = x.audit(); !s.ok()) return x.block(s);
    if (x.current.phase == Phase::connecting) {
        if (auto s = attempt([&] { return x.fw->install(x.full); }); !s.ok()) return x.block(s);
        if (auto s = x.audit(); !s.ok()) return x.block(s);
    }
    if (Clock::now() >= x.deadline()) return x.block({Error::stale});
    x.expires = now + x.lease;
    x.current.phase = Phase::online;
    x.wake.notify_one();
    return x.current;
}

Result<std::uint64_t> NetworkLock::reserve_hotspot(std::uint64_t generation, std::uint64_t tun_luid) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (x.reservation) return {{Error::hotspot_busy}};
    if (!x.current.online() || generation != x.current.generation) return {{Error::stale}};
    if (!tun_luid || std::ranges::none_of(x.full.permits, [&](const Permit& p) {
        return p.match == Match::tunnel && p.luid == tun_luid;
    })) return {{Error::hotspot_mismatch}};
    if (auto s = x.audit(); !s.ok()) { x.block(s); return {s}; }
    if (Clock::now() >= x.deadline()) { x.block({Error::stale}); return {{Error::stale}}; }
    x.reservation = ++x.next_token;
    x.revoked_path = false;
    x.current.hotspot_reserved = true;
    return {{}, x.reservation};
}

bool NetworkLock::allow_hotspot(std::uint64_t token, const HotspotPath& path) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (!token || token != x.reservation || x.revoked_path || !x.current.online()) return false;
    const auto deny = [&](Status reason) { x.block(reason); return false; };
    const auto now = Clock::now();
    const auto previous = x.deadline();
    if (now >= previous) return deny({Error::stale});
    if (x.hotspot && *x.hotspot != path) return deny({Error::hotspot_mismatch});
    if (auto s = x.audit(); !s.ok()) return deny(s);
    if (!x.hotspot) {
        try {
            auto plan = with_hotspot(x.full, path);
            if (!plan.ok()) return deny(plan.status);
            if (auto s = x.fw->install(plan.value); !s.ok()) return deny(s);
            if (auto s = x.audit(); !s.ok()) return deny(s);
            x.hotspot = path;
            x.current.hotspot_allowed = true;
        } catch (...) { return deny({Error::internal}); }
    }
    // Renew only the sharing watchdog, never the independent proxy proof.
    const auto renewed = now + x.lease;
    if (Clock::now() >= std::min(renewed, previous)) return deny({Error::stale});
    x.hotspot_expires = renewed;
    x.wake.notify_one();
    return true;
}

void NetworkLock::revoke_hotspot(std::uint64_t token, bool release) noexcept {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (!token || x.reservation != token) return;
    x.revoked_path = true;
    if (x.hotspot) {
        // Reverting to the host-only plan keeps the persistent deny in place.
        // If the replacement fails, close the entire permit session.
        auto status = Clock::now() >= x.deadline() ? Status{Error::stale} :
            attempt([&] { return x.fw->install(x.full); });
        if (status.ok()) status = x.audit();
        if (status.ok() && Clock::now() >= x.deadline()) status = {Error::stale};
        if (!status.ok()) x.block(status);
        x.hotspot.reset();
        x.current.hotspot_allowed = false;
    }
    if (release) {
        x.reservation = 0;
        x.current.hotspot_reserved = false;
    }
    x.wake.notify_one();
}

Snapshot NetworkLock::trip() {
    std::lock_guard lock(impl_->mutex);
    return impl_->block({Error::revoked});
}

Snapshot NetworkLock::disable() {
    return disable(snapshot().generation);
}

Snapshot NetworkLock::disable(std::uint64_t expected_generation) {
    auto& x = *impl_;
    std::lock_guard lock(x.mutex);
    if (x.current.generation != expected_generation) {
        auto result = x.current;
        result.reason = {Error::stale};
        return result;
    }
    if (x.current.control_only && Clock::now() >= x.deadline()) return x.block({Error::stale});
    if (x.reservation) {
        auto result = x.current;
        result.reason = {Error::hotspot_busy};
        return result;
    }
    // A failed unlock may restore an existing protection, never introduce it
    // on a machine whose lock was off, unchecked or initially denied.
    const bool was_armed = x.leased() || x.current.blocked() || x.retry_block;
    x.retry_block = was_armed;
    const auto stopped = attempt([&] { return x.fw->close(); });
    if (!stopped.ok()) return x.finish(Phase::unconfirmed, {}, stopped);
    // The watchdog shares this mutex and cannot invalidate a slow close.
    if (x.current.control_only && Clock::now() >= x.deadline()) return x.block({Error::stale});
    const auto removed = attempt([&] { return x.fw->remove_base(); });
    if (!removed.ok()) return x.finish(Phase::unconfirmed, {}, removed);
    const auto state = x.present();
    if (!state.ok() || state.value) {
        const auto failure = state.ok() ? Status{Error::verify_failed} : state.status;
        if (was_armed) return x.block(failure);
        return x.finish(Phase::unconfirmed, {}, failure);
    }
    if (x.current.control_only && Clock::now() >= x.deadline()) return x.block({Error::stale});
    x.retry_block = false;
    return x.finish(Phase::off, {});
}

} // namespace fc::strict
