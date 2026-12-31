#include "speed_address.h"
#include "diagnostic_evidence.h"
#include "diagnostic_labels.h"
#include "diagnostic_process.h"
#include "diagnostic_request.h"
#include "desktop_core.h"
#include "platform_text.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <thread>
#ifdef _WIN32
#include <iphlpapi.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#endif

namespace fc::diag {
namespace {
using namespace std::chrono_literals;
struct Job {
    SpeedRoute route;
    int site, timeout;
    Path path;
    std::stop_token stop;
};
View failed(int site, Path path, std::string key) {
    View out;
    out.site = site;
    out.path = path;
    out.has_result = true;
    out.issue = std::move(key);
    return out;
}
struct Confidential {
    std::string bytes;
    ~Confidential() { platform_text::wipe(bytes.data(), bytes.size()); }
};

// The OS proxy mailbox belongs to the UI thread. Read the core's atomic
// ownership marker here and let the helper resolve the OS policy itself.
bool available(const DesktopCore& core, const SpeedRoute& route, Path path) {
    if (path == Path::mixed) return true;
    if (path == Path::system) return core.owns_system_proxy(route.instance);
    const auto state = core.snapshot();
    return state.tun_known && state.tun && state.tun->luid && state.tun->instance == route.instance &&
           state.instance == route.instance && state.applied == route.applied;
}

// Do not try the physical interface simply because the machine supports
// the requested family. Leave the socket unbound so the probe still tests
// the actual route chosen by the OS, including any exclusions.
bool tunnel_family(std::uint64_t luid, Path path) {
    const auto family = path == Path::tun6 ? AF_INET6 : AF_INET;
    auto usable = [family](const sockaddr* addr) {
        if (!addr || addr->sa_family != family) return false;
        if (family == AF_INET) {
            const auto ip = ntohl(reinterpret_cast<const sockaddr_in*>(addr)->sin_addr.s_addr);
            return ip && (ip >> 24) != 127 && (ip >> 16) != 0xa9fe;
        }
        const auto* ip = &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr;
        return !IN6_IS_ADDR_LINKLOCAL(ip) && !IN6_IS_ADDR_UNSPECIFIED(ip) &&
               !IN6_IS_ADDR_LOOPBACK(ip) && !IN6_IS_ADDR_V4MAPPED(ip);
    };
#ifdef _WIN32
    MIB_UNICASTIPADDRESS_TABLE* table = nullptr;
    if (GetUnicastIpAddressTable(ADDRESS_FAMILY(family), &table) != NO_ERROR) return false;
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> cleanup(table, FreeMibTable);
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.InterfaceLuid.Value == luid && row.DadState == IpDadStatePreferred &&
            !row.SkipAsSource && usable(reinterpret_cast<const sockaddr*>(&row.Address))) return true;
    }
#else
    ifaddrs* list = nullptr;
    if (getifaddrs(&list)) return false;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> cleanup(list, freeifaddrs);
    for (auto* it = list; it; it = it->ifa_next)
        if (it->ifa_name && (it->ifa_flags & IFF_UP) && if_nametoindex(it->ifa_name) == luid &&
            usable(it->ifa_addr)) return true;
#endif
    return false;
}

View run(DesktopCore& core, const Job& job) try {
    const auto& route = job.route;
    if (!available(core, route, job.path))
        return failed(job.site, job.path, job.path == Path::system ? "diag.error.system" : "diag.error.tun");
    if (!owns_speed_listener(route)) return failed(job.site, job.path, "diag.error.owner");
    const bool socket = job.path == Path::tun4 || job.path == Path::tun6;
    if (socket) {
        const auto tun = core.snapshot().tun;
        if (!tun || tun->instance != route.instance) return failed(job.site, job.path, "diag.error.changed");
        if (!tunnel_family(tun->luid, job.path)) return failed(job.site, job.path, "diag.error.family");
    }
    Confidential auth{socket ? std::string{} : core.proxy_auth(route)};
    if (auth.bytes.size() > 1024 || auth.bytes.find_first_of("\0\r\n", 0, 3) != std::string::npos)
        return failed(job.site, job.path, "diag.error.auth");
    const ProbeRequest probe{route.port, unsigned(job.timeout), unsigned(job.site), route.pid,
                             static_cast<unsigned>(job.path), route.lan};
    Confidential request{probe.header()};
    request.bytes += '\n';
    request.bytes.reserve(request.bytes.size() + auth.bytes.size() + 1);
    request.bytes += auth.bytes;
    request.bytes += '\n';
    Evidence evidence{route, job.site, Clock::now(), job.path};
    const auto deadline = evidence.started + std::chrono::milliseconds(job.timeout) + 3500ms;
    Clock::time_point last{};
    std::string error;
    auto capture = [&] {
        if (job.stop.stop_requested()) error = "diag.error.cancel";
        else if (Clock::now() >= deadline) error = "diag.error.timeout";
        else if (core.speed_route() != route || !available(core, route, job.path)) error = "diag.error.changed";
        if (!error.empty()) return false;
        const auto sample = core.snapshot().trace;
        if (sample && sample->sampled > last) {
            evidence.observe(*sample, Clock::now());
            last = sample->sampled;
        }
        return true;
    };
    auto line = fc::diag::exchange(request.bytes, capture);
    if (!capture()) return failed(job.site, job.path, error);
    if (line.empty()) return failed(job.site, job.path, "diag.error.launch");
    if (!owns_speed_listener(route)) return failed(job.site, job.path, "diag.error.changed");
    auto result = evidence.finish(line);
    if (result.associated) {
        const auto names = core.route_labels(route);
        PathLabels(names.get()).annotate(result.match);
    }
    return result;
} catch (...) { return failed(job.site, job.path, "diag.error.launch"); }

// The active-connections page refreshes a short lease. If the view goes
// away without a final UI callback, collection still stops automatically.
class Service {
    DesktopCore& core = desktop_core();
    std::mutex lock;
    std::condition_variable_any wake;
    View report;
    std::optional<SpeedRoute> checked;
    std::optional<Job> pending;
    std::stop_source cancellation;
    Clock::time_point until{};
    std::jthread worker;

    void loop(std::stop_token stop) {
        std::unique_lock guard(lock);
        while (!stop.stop_requested()) {
            if (pending) {
                const auto job = *pending;
                pending.reset();
                core.enable_trace(true);
                guard.unlock();
                auto result = run(core, job);
                guard.lock();
                report = job.stop.stop_requested() ? failed(job.site, job.path, "diag.error.cancel") : std::move(result);
            } else if (until > Clock::now()) {
                const auto deadline = until;
                wake.wait_until(guard, stop, deadline, [&]{ return pending || until < deadline; });
            } else {
                core.enable_trace(false);
                wake.wait(guard, stop, [&]{ return pending || until > Clock::now(); });
            }
        }
        core.enable_trace(false);
    }

public:
    Service() : worker([this](std::stop_token s) { loop(s); }) {}
    ~Service() { shutdown(); }

    void start(int site, int timeout, Path path) {
        if ((site != 0 && site != 1) || path < Path::mixed || path > Path::tun6) return;
        std::lock_guard guard(lock);
        if (report.busy || !worker.joinable()) return;
        checked = core.speed_route();
        if (!checked) {
            report = failed(site, path, "diag.error.core");
            return;
        }
        report = {};
        report.busy = true;
        report.site = site;
        report.path = path;
        cancellation = {};
        pending = Job{*checked, site, std::clamp(timeout, 1, 60000), path, cancellation.get_token()};
        wake.notify_one();
    }
    View poll(int tab) {
        View view;
        std::optional<SpeedRoute> route;
        {
            std::lock_guard guard(lock);
            if (!worker.joinable()) return {};
            until = tab == 2 ? Clock::now() + 1500ms : Clock::time_point{};
            core.enable_trace(tab == 2 || report.busy);
            wake.notify_one();
            if (tab == 0) return {};
            route = core.speed_route();
            view = report;
            view.ready = route.has_value();
            view.stale = view.has_result && checked && (checked != route ||
                (view.issue.empty() && !available(core, *checked, view.path)));
        }
        if (tab == 2 && route) {
            auto frame = core.snapshot().trace;
            if (frame && current(*frame, *route, Clock::now())) {
                view.valid = true;
                view.truncated = frame->truncated;
                view.rows.reserve(frame->rows.size());
                const auto names = core.route_labels(*route);
                PathLabels paths(names.get());
                for (const auto& row : frame->rows) {
                    view.rows.push_back(display(row));
                    paths.annotate(view.rows.back());
                }
            }
        }
        return view;
    }
    void cancel() {
        std::lock_guard guard(lock);
        cancellation.request_stop();
    }
    void shutdown() {
        if (!worker.joinable()) return;
        cancel();
        worker.request_stop();
        worker.join();
    }
};

Service& service() {
    static Service instance;
    return instance;
}
} // namespace
View poll(int tab) { return service().poll(tab); }
void start(int site, int timeout_ms, Path path) { service().start(site, timeout_ms, path); }
void cancel() { service().cancel(); }
void shutdown() { service().shutdown(); }
} // namespace fc::diag
