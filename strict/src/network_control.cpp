#include <fc/network_control.h>
#include <fc/strict_hotspot.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace fc::network {
namespace {
namespace hs = fc::hotspot;
using Phase = strict::Phase;
using Op = Operation;
using namespace std::chrono_literals;

bool stopped(const hs::Snapshot& ap) {
    return ap.worker.ok() && ap.pending == hs::Operation::none &&
           ap.session.phase == hs::Phase::idle && ap.session.stopped_confirmed;
}

bool valid(const Tunnel& t) {
    return t.luid && t.instance && !t.id.empty() && hs::adapter_id(t.id) == t.id;
}

bool matches(const strict::Snapshot& s, const Tunnel& t, bool protect) {
    return protect ? s.online() && !s.tun_pending && s.tun_luid == t.luid
                   : s.phase == Phase::off && s.enforcement.ok();
}

struct Command {
    Op op;
    std::optional<hs::AccessPoint> settings;
    std::optional<Tunnel> expected;
    bool known;
    std::uint64_t confirmation;
    bool tun, protection, smart;
};
} // namespace

bool Snapshot::sharing() const noexcept {
    return tun_known && tun && tun == hotspot_owner && hotspot.worker.ok() && hotspot.pending == hs::Operation::none &&
           hotspot.session.active() && hotspot.session.tun_id == tun->id &&
           matches(lock, *tun, protection) && (!protection || lock.hotspot_allowed);
}

struct Controller::Impl {
    std::shared_ptr<strict::NetworkLock> guard;
    std::shared_ptr<Runtime> runtime;
    HotspotFactory factory;
    std::mutex mutex;
    std::condition_variable wake;
    bool closing = false;
    std::optional<Command> queued;
    Snapshot published;
    // Only the control worker touches the fields below. No driver operation,
    // callback, wait for service cleanup or thread join holds the UI mutex.
    Snapshot seen;
    std::optional<Tunnel> bound_owner;
    std::uint64_t bound_generation = 0;
    std::unique_ptr<hs::Service> ap;
    std::thread worker;

    Impl(std::shared_ptr<strict::NetworkLock> lock, std::shared_ptr<Runtime> core, HotspotFactory make)
        : guard(std::move(lock)), runtime(std::move(core)), factory(std::move(make)) {
        if (!guard || !runtime || !factory) throw std::invalid_argument("Missing network control dependency");
        worker = std::thread([this] { run(); });
    }

    ~Impl() {
        {
            std::lock_guard lock(mutex);
            closing = true;
            queued.reset();
        }
        wake.notify_one();
        worker.join();
    }

    Error submit(Op op, std::optional<hs::AccessPoint> settings = {}, std::uint64_t confirmation = 0,
                 bool tun = false, bool protection = false, bool smart = false) {
        std::lock_guard lock(mutex);
        const auto active = published.pending;
        const bool cancel_core = op == Op::core_stop &&
            (active == Op::core_start || active == Op::core_restart || active == Op::core_reload);
        if (closing) return Error::busy;
        if (active != Op::none) {
            if (active == op && (op == Op::tun_off || op == Op::hotspot_off ||
                op == Op::protection_on || op == Op::protection_off || op == Op::core_stop ||
                op == Op::core_start)) return Error::none;
            // TUN shutdown can overtake a queued or in-progress AP start. An
            // accepted shutdown may never be overtaken by another start.
            const bool cancel_start = active == Op::hotspot_on &&
                (op == Op::hotspot_off || op == Op::tun_off || op == Op::protection_on ||
                 op == Op::core_stop || op == Op::core_restart);
            if (!cancel_start && !cancel_core && !(active == Op::diagnose && op == Op::core_stop) &&
                !(active == Op::hotspot_off &&
                (op == Op::tun_off || op == Op::core_stop || op == Op::core_restart)))
                return Error::busy;
        }
        queued = Command{op, std::move(settings), published.tun, published.tun_known && !cancel_core,
                         confirmation, tun, protection, smart};
        published.pending = op;
        published.result = Error::none;
        ++published.revision;
        wake.notify_one();
        return Error::none;
    }

    void publish(bool finished = false) {
        std::lock_guard lock(mutex);
        const auto pending = finished && !queued ? Op::none : published.pending;
        const auto revision = published.revision + 1;
        published = seen;
        published.pending = pending;
        published.revision = revision;
    }

    void read_tun() {
        seen.tun_known = false;
        seen.tun.reset();
        try {
            auto current = runtime->tunnel();
            if (current && !valid(*current)) return;
            seen.tun = std::move(current);
            seen.tun_known = true;
        } catch (...) {}
    }

    void observe() {
        read_tun();
        try { seen.core_running = runtime->core_running(); }
        catch (...) { seen.core_running.reset(); }
        if (ap) seen.hotspot = ap->snapshot();
        seen.lock = guard->snapshot();
        if (seen.lock.online() && seen.lock.tun_luid) {
            // Do not let a replacement reuse a still-live lease, even if its
            // interface identifiers match. A late failure can revoke only the
            // observed generation and never arms an unprotected machine.
            if (!seen.tun || seen.tun->luid != seen.lock.tun_luid ||
                (seen.lock.generation == bound_generation && bound_owner != seen.tun)) {
                seen.lock = guard->heartbeat(seen.lock.generation, {});
            } else {
                bound_owner = seen.tun;
                bound_generation = seen.lock.generation;
            }
        }
        if (seen.lock.phase != Phase::off && seen.lock.phase != Phase::unchecked &&
            seen.lock.phase != Phase::unconfirmed) seen.protection = true;
        if (ap && seen.hotspot.session.active() && seen.hotspot.pending == hs::Operation::none &&
            !seen.sharing()) {
            ap->request_stop();
            seen.hotspot = ap->snapshot();
        }
    }

    bool interrupted() {
        std::lock_guard lock(mutex);
        return closing || queued.has_value();
    }

    // A successful enqueue says nothing about whether AP and ICS have stopped.
    // Only inspect the owning service. A failed/late stop never authorizes TUN
    // teardown. Keep the service for an explicit retry.
    Error wait_ap(bool starting) {
        auto check_due = std::chrono::steady_clock::now() + 100ms;
        for (;;) {
            seen.hotspot = ap->snapshot();
            seen.lock = guard->snapshot();
            if (!seen.hotspot.worker.ok()) {
                // A platform constructor can fail after request_start was
                // accepted. Only a never-dispatched service is safe to discard.
                if (!seen.hotspot.start_dispatched) {
                    ap.reset();
                    seen.hotspot_owner.reset();
                    if (!starting) return Error::none;
                }
                return Error::hotspot_failed;
            }
            if (seen.hotspot.pending == hs::Operation::none) break;
            // Sharing can take longer than a strict lease. Keep renewing only
            // on fresh proof, without recursively entering the cleanup path.
            if (std::chrono::steady_clock::now() >= check_due && runtime->core_running().value_or(false) &&
                (seen.lock.online() || seen.lock.phase == Phase::off)) {
                if (!runtime->check_core() && starting) {
                    ap->request_stop();
                    return Error::runtime_failed;
                }
                check_due = std::chrono::steady_clock::now() + 100ms;
            }
            std::unique_lock lock(mutex);
            if (wake.wait_for(lock, 10ms, [&] { return closing || (queued && queued->op != Op::refresh); }))
                return Error::busy;
        }
        if (starting) {
            read_tun();
            if (seen.tun != seen.hotspot_owner || !seen.sharing()) {
                if (seen.hotspot.session.active()) ap->request_stop();
                return seen.tun == seen.hotspot_owner ? Error::hotspot_failed : Error::tun_changed;
            }
        } else if (!stopped(seen.hotspot) || seen.lock.hotspot_reserved || seen.lock.hotspot_allowed)
            return Error::cleanup_failed;
        return Error::none;
    }

    Error stop_ap() {
        if (ap) {
            ap->request_stop();
            if (auto result = wait_ap(false); result != Error::none) return result;
            ap.reset();
            seen.hotspot_owner.reset();
        }
        seen.lock = guard->snapshot();
        if (seen.lock.hotspot_reserved || seen.lock.hotspot_allowed) return Error::cleanup_failed;
        return Error::none;
    }

    Error start_ap(Command& cmd) {
        if (!seen.tun_known) return Error::tun_unknown;
        if (!seen.tun) return Error::tun_required;
        if (cmd.known && cmd.expected != seen.tun) return Error::tun_changed;
        if (ap && !stopped(seen.hotspot)) return Error::busy;
        const auto owner = *seen.tun;
        const auto protect = seen.protection;
        const auto generation = seen.lock.generation;
        if (!matches(seen.lock, owner, protect)) return Error::protection_required;
        if (seen.lock.hotspot_reserved) return Error::cleanup_failed;
        hs::Request request{owner.id, std::move(cmd.settings)};
        if (!hs::validate(request).ok()) return Error::invalid_request;
        auto ready = [core = runtime, lock = guard, owner, protect, generation](std::string_view id) {
            const auto current = lock->snapshot();
            return id == owner.id && (!protect || current.generation == generation) &&
                   matches(current, owner, protect) &&
                   core->tunnel() == owner;
        };
        auto forward = protect ? strict::make_hotspot_guard(guard, generation) : nullptr;
        if (interrupted()) return Error::busy;
        auto service = factory(std::move(ready), std::move(forward));
        if (!service) return Error::hotspot_failed;
        if (interrupted()) return Error::busy;
        if (!service->request_start(std::move(request)).ok()) return Error::hotspot_failed;
        ap = std::move(service);
        seen.hotspot_owner = owner;
        return wait_ap(true);
    }

    Error transition(const Command& cmd) {
        const bool enable = cmd.op == Op::protection_on;
        const bool disable = cmd.op == Op::protection_off;
        const bool change_tun = cmd.op == Op::tun_on || cmd.op == Op::tun_off;
        const auto action = cmd.op == Op::core_start ? CoreAction::start :
                            cmd.op == Op::core_stop ? CoreAction::stop :
                            cmd.op == Op::core_restart ? CoreAction::restart : CoreAction::update;
        const bool stop = action == CoreAction::stop;
        std::unique_ptr<RestartGuard> reservation;
        if (action != CoreAction::update) {
            const auto running = runtime->core_running();
            if (!running) return Error::invalid_request;
            if (action == CoreAction::start && *running && (!seen.protection || seen.lock.online()))
                return Error::none;
        }
        const auto initial_lock = seen.lock;
        const auto before = seen.tun;
        const bool known = seen.tun_known;
        if (enable) {
            if (seen.protection && (seen.lock.blocked() || seen.lock.online() ||
                seen.lock.phase == Phase::connecting)) return Error::none;
            if (!runtime->prepare_protection(cmd.smart, reservation)) return Error::invalid_request;
            if (interrupted()) return Error::busy;
            seen.smart = cmd.smart;
            // Tighten the default before tearing down an unprotected AP.
            seen.protection = true;
            seen.lock = guard->arm();
            publish();
            if (!seen.lock.blocked()) return Error::protection_failed;
        } else if (disable) {
            if (seen.lock.phase == Phase::off) {
                // An earlier enable could have failed before installing the
                // base. Do not arm just to acknowledge a confirmed off state.
                seen.protection = false;
                return Error::none;
            }
            if ((ap && !stopped(seen.hotspot)) || seen.lock.hotspot_reserved ||
                seen.lock.hotspot_allowed) return Error::stop_hotspot_first;
        } else if (known && before && cmd.op == Op::tun_on) return Error::none;

        const bool want_tun = !stop && (change_tun ? cmd.op == Op::tun_on : before.has_value());
        const bool protect = seen.protection && !disable;
        Transition change{before, want_tun, protect, false, action, seen.lock.generation,
                          [this] { return interrupted(); }, nullptr, cmd.confirmation};
        // Ask for confirmation before taking down a working AP or revoking a
        // healthy lease. Explicit stop and tightening protection never wait for it.
        const bool replace = action == CoreAction::restart || disable ||
            (change_tun && want_tun != before.has_value() && (!protect || seen.lock.online()));
        if (replace && known && seen.core_running.value_or(false) &&
            !runtime->prepare_change(change, reservation)) return Error::runtime_failed;

        if (cmd.op == Op::tun_off || enable || stop || action == CoreAction::restart) {
            if (auto e = stop_ap(); e != Error::none) return e;
            publish();
        } else if (ap && !stopped(seen.hotspot)) return Error::busy;

        read_tun();
        // A failed stop may leave the owned process in cleanup with an unknown
        // NIC. Only retrying that stop is allowed after the AP barrier.
        if ((!known || !seen.tun_known) && !stop) return Error::tun_unknown;
        if (seen.tun != before || (!enable && !disable && known && cmd.known && cmd.expected != before))
            return Error::tun_changed;
        if (cmd.op == Op::tun_off && !before) return Error::none;
        if (!stop && (seen.lock.phase == Phase::unconfirmed || seen.lock.phase == Phase::unchecked))
            return Error::protection_failed;

        bool keep_blocked = change_tun && protect && (!initial_lock.online() ||
            !seen.lock.online() || initial_lock.generation != seen.lock.generation);
        // Revoke grants for the old binding. Never arm an unprotected machine
        // merely because TUN is being changed.
        if (seen.protection && !seen.lock.blocked()) {
            seen.lock = guard->trip();
            if (!seen.lock.blocked() && !stop) return Error::protection_failed;
            if (change_tun && initial_lock.generation + 1 != seen.lock.generation) keep_blocked = true;
            publish();
        }
        if (interrupted()) return Error::busy;
        const auto fail = [&](Error result) {
            if (seen.protection) seen.lock = guard->trip();
            return result;
        };
        const auto generation = seen.lock.generation;
        change.lock_generation = generation;
        change.keep_blocked = keep_blocked;
        change.restart_guard = reservation.get();
        if (!runtime->apply(change)) return fail(Error::runtime_failed);
        read_tun();
        if (!seen.tun_known || seen.tun.has_value() != want_tun)
            return fail(Error::runtime_failed);
        seen.lock = guard->snapshot();
        if (disable) {
            const bool local = seen.lock.control_only && seen.lock.phase == Phase::connecting &&
                               seen.lock.generation == generation + 1 && seen.lock.enforcement.ok();
            if (interrupted() || (!local && (!seen.lock.blocked() || seen.lock.generation != generation)))
                return fail(Error::protection_failed);
            seen.lock = guard->disable(seen.lock.generation);
            if (seen.lock.phase != Phase::off || !seen.lock.enforcement.ok())
                return Error::protection_failed;
            seen.protection = false;
        } else if (protect) {
            if (!seen.lock.blocked() && (keep_blocked || !seen.lock.online() ||
                seen.lock.tun_luid != (seen.tun ? seen.tun->luid : 0)))
                return fail(Error::protection_failed);
        }
        return Error::none;
    }

    Error execute(Command& cmd) {
        if (cmd.op == Op::diagnose)
            return runtime->diagnose(cmd.tun, cmd.protection) ? Error::none : Error::invalid_request;
        observe();
        if (cmd.op == Op::hotspot_off) return stop_ap();
        // Read persistent state on the first explicit request, never in a
        // constructor. Reuse a known-off observation for ordinary AP polls.
        if (seen.lock.phase == Phase::unchecked || cmd.op == Op::refresh ||
            seen.lock.phase == Phase::unconfirmed)
            seen.lock = guard->inspect();
        if (seen.lock.blocked() || seen.lock.online() || seen.lock.phase == Phase::connecting)
            seen.protection = true;
        if (cmd.op == Op::repair) {
            // Deliberate recovery only. Do not start a replacement core, read
            // staged YAML or touch unrelated adapters, routes and proxy state.
            if (seen.lock.phase == Phase::off && seen.lock.enforcement.ok()) {
                // "Off" can be an old observation. Reconcile just our rules
                // and verify absence without interrupting an ordinary child.
                seen.lock = guard->disable(seen.lock.generation);
                if (seen.lock.phase != Phase::off || !seen.lock.enforcement.ok()) return Error::protection_failed;
                seen.protection = false;
                return Error::none;
            }
            if ((ap && !stopped(seen.hotspot)) || seen.lock.hotspot_allowed || seen.lock.hotspot_reserved)
                return Error::stop_hotspot_first;
            if (seen.lock.online() || seen.lock.phase == Phase::connecting)
                seen.lock = guard->trip();
            if (seen.core_running.value_or(false) || !seen.tun_known || seen.tun) {
                if (!runtime->apply({seen.tun, false, true, true, CoreAction::stop, seen.lock.generation, {}}))
                    return Error::cleanup_failed;
            }
            seen.lock = guard->snapshot();
            seen.lock = guard->disable(seen.lock.generation);
            if (seen.lock.phase != Phase::off || !seen.lock.enforcement.ok()) return Error::protection_failed;
            seen.protection = false;
            seen.smart = false;
            return Error::none;
        }
        if (cmd.op == Op::refresh) {
            if (!seen.lock.enforcement.ok()) return Error::protection_failed;
            return seen.tun_known ? Error::none : Error::tun_unknown;
        }
        if (cmd.op == Op::core_reload) {
            if (!seen.core_running.value_or(false) || !seen.tun_known || seen.tun ||
                !cmd.known || cmd.expected || seen.protection || seen.lock.phase != Phase::off ||
                !seen.lock.enforcement.ok() || seen.lock.hotspot_reserved || seen.lock.hotspot_allowed ||
                (ap && !stopped(seen.hotspot))) return Error::invalid_request;
            if (interrupted()) return Error::busy;
            Transition change{{}, false, false, false, CoreAction::reload, seen.lock.generation,
                              [this] { return interrupted(); }};
            return runtime->apply(change) ? Error::none : Error::runtime_failed;
        }
        if (cmd.op == Op::hotspot_on) return start_ap(cmd);
        return transition(cmd);
    }

    void run() {
        std::unique_lock lock(mutex);
        auto due = std::chrono::steady_clock::now() + 100ms;
        while (!closing) {
            if (!queued) {
                const auto ready = [&] { return closing || queued.has_value(); };
                if (published.revision == 0) { wake.wait(lock, ready); continue; }
                if (wake.wait_until(lock, due, ready)) continue;
            }
            // Frequent refresh requests must not starve health checks.
            if (!queued || ((queued->op == Op::refresh || queued->op == Op::diagnose) &&
                            std::chrono::steady_clock::now() >= due)) {
                lock.unlock();
                const auto prior = seen.lock;
                const auto revision = seen.hotspot.revision;
                const auto prior_tun = seen.tun;
                const auto prior_core = seen.core_running;
                const auto known = seen.tun_known;
                bool failed = false;
                try {
                    if (!runtime->check_core()) {
                        failed = true;
                        seen.result = stop_ap();
                        if (seen.result == Error::none) {
                            seen.result = Error::runtime_failed;
                            if (!runtime->apply({{}, false, seen.protection, true, CoreAction::cleanup, 0, {}}))
                                seen.result = Error::cleanup_failed;
                        }
                    }
                } catch (...) {
                    if (seen.protection) guard->trip();
                    seen.result = Error::internal;
                    failed = true;
                }
                observe();
                if (failed || prior_core != seen.core_running || prior.phase != seen.lock.phase ||
                    prior.generation != seen.lock.generation ||
                    prior.hotspot_allowed != seen.lock.hotspot_allowed ||
                    prior.hotspot_reserved != seen.lock.hotspot_reserved ||
                    prior.tun_pending != seen.lock.tun_pending || prior_tun != seen.tun ||
                    known != seen.tun_known || revision != seen.hotspot.revision) publish();
                lock.lock();
                due = std::chrono::steady_clock::now() + 100ms;
                continue;
            }
            auto cmd = std::move(*queued);
            queued.reset();
            lock.unlock();
            try { seen.result = execute(cmd); }
            catch (...) {
                if (cmd.op != Op::diagnose && seen.protection) guard->trip();
                seen.result = Error::internal;
            }
            if (cmd.op != Op::diagnose) observe();
            publish(true);
            lock.lock();
        }
        lock.unlock();
        if (ap) ap->request_stop();
        ap.reset();
    }
};

Controller::Controller(std::shared_ptr<strict::NetworkLock> lock, std::shared_ptr<Runtime> runtime,
                       HotspotFactory factory)
    : impl_(std::make_unique<Impl>(std::move(lock), std::move(runtime), std::move(factory))) {}
Controller::~Controller() = default;

Error Controller::request_refresh() { return impl_->submit(Op::refresh); }
Error Controller::request_diagnose(bool tun, bool protection) {
    return impl_->submit(Op::diagnose, {}, 0, tun, protection);
}
Error Controller::request_core(bool enabled, std::uint64_t confirmation) {
    return impl_->submit(enabled ? Op::core_start : Op::core_stop, {}, confirmation);
}
Error Controller::request_reload_core() {
    return impl_->submit(Op::core_reload);
}
Error Controller::request_restart_core(std::uint64_t confirmation) {
    return impl_->submit(Op::core_restart, {}, confirmation);
}
Error Controller::request_tun(bool enabled, std::uint64_t confirmation) {
    return impl_->submit(enabled ? Op::tun_on : Op::tun_off, {}, confirmation);
}
Error Controller::request_repair() { return impl_->submit(Op::repair); }
Error Controller::request_protection(bool enabled, std::uint64_t confirmation, bool smart) {
    return impl_->submit(enabled ? Op::protection_on : Op::protection_off, {}, confirmation, false, false, smart);
}
Error Controller::request_hotspot(bool enabled, std::optional<hs::AccessPoint> settings) {
    if (!enabled && settings) return Error::invalid_request;
    return impl_->submit(enabled ? Op::hotspot_on : Op::hotspot_off, std::move(settings));
}
Snapshot Controller::snapshot() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->published;
}

const char* describe(Error e) noexcept {
    switch (e) {
    case Error::none: return "完成";
    case Error::busy: return "正在切换网络状态";
    case Error::invalid_request: return "当前运行环境不支持此操作或参数无效";
    case Error::tun_required: return "请先开启 TUN 再启动代理热点";
    case Error::tun_unknown: return "无法核实 TUN 状态";
    case Error::tun_changed: return "TUN 实例已变化，已取消本次操作";
    case Error::runtime_failed: return "内核未完成网络切换";
    case Error::protection_required: return "请先确认严格代理已连接并绑定当前 TUN";
    case Error::protection_failed: return "无法确认防泄漏状态";
    case Error::stop_hotspot_first: return "请先停止代理热点，再解除防泄漏";
    case Error::hotspot_failed: return "热点启动或运行失败";
    case Error::cleanup_failed: return "尚未确认热点和网络共享都已停止，请重试";
    case Error::internal: return "网络联动后台异常";
    }
    return "未知错误";
}
} // namespace fc::network
