#ifdef __APPLE__
#include <libproc.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <cstring>
#include <vector>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <psapi.h>
#endif
#include "traffic_live.h"
#include "traffic.h"
#include "desktop_core.h"
#include <condition_variable>
#include <mutex>
#include <thread>

namespace fc {
namespace {
const auto launched = MeterClock::now();

#ifdef __APPLE__
std::optional<std::uint64_t> resident_memory(pid_t pid) {
    proc_taskinfo task{};
    if (pid <= 0 || proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, sizeof task) != sizeof task) return {};
    return task.pti_resident_size;
}

std::optional<std::uint64_t> desktop_memory() { return resident_memory(getpid()); }

std::optional<AdapterTotals> read_interfaces() {
    // The routing table's IFINFO2 messages carry 64-bit counters. Count
    // Ethernet and Wi-Fi once, excluding tunnel, loopback and bridge devices.
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
    size_t size = 0;
    if (sysctl(mib, 6, nullptr, &size, nullptr, 0) || !size) return {};
    std::vector<char> bytes(size);
    if (sysctl(mib, 6, bytes.data(), &size, nullptr, 0)) return {};
    AdapterTotals totals;
    for (size_t pos = 0; pos < size;) {
        if_msghdr2 row{};
        if (size - pos < 4) return {};
        std::memcpy(&row, bytes.data() + pos, 4);
        if (row.ifm_msglen < 4 || row.ifm_msglen > size - pos) return {};
        if (row.ifm_type == RTM_IFINFO2 && row.ifm_msglen >= sizeof row) {
            std::memcpy(&row, bytes.data() + pos, sizeof row);
            char name[IF_NAMESIZE]{};
            if ((row.ifm_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING) &&
                if_indextoname(row.ifm_index, name) && std::string_view(name).starts_with("en"))
                totals.emplace(row.ifm_index, TrafficBytes{row.ifm_data.ifi_ibytes, row.ifm_data.ifi_obytes});
        }
        pos += row.ifm_msglen;
    }
    return totals;
}

// Do not enumerate other processes' TCP sockets to approximate the count.
std::optional<std::uint32_t> machine_tcp() { return {}; }
#else
std::optional<std::uint64_t> desktop_memory() {
    PROCESS_MEMORY_COUNTERS counters{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof counters)) return {};
    return counters.WorkingSetSize;
}

std::optional<AdapterTotals> read_interfaces() {
    MIB_IF_TABLE2* table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR || !table) return {};
    const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> release(table, FreeMibTable);
    AdapterTotals totals;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.OperStatus != IfOperStatusUp || !row.InterfaceAndOperStatusFlags.HardwareInterface ||
            row.InterfaceAndOperStatusFlags.FilterInterface || row.Type == IF_TYPE_SOFTWARE_LOOPBACK ||
            row.Type == IF_TYPE_TUNNEL) continue;
        totals.emplace(row.InterfaceLuid.Value, TrafficBytes{row.InOctets, row.OutOctets});
    }
    return totals;
}

std::optional<std::uint32_t> machine_tcp() {
    // Read aggregate counts only. No enumeration of sockets, peers or PIDs.
    MIB_TCPSTATS v4{}, v6{};
    if (GetTcpStatisticsEx(&v4, AF_INET) != NO_ERROR || GetTcpStatisticsEx(&v6, AF_INET6) != NO_ERROR) return {};
    return v4.dwCurrEstab + v6.dwCurrEstab;
}
#endif

class Monitor {
    TrafficMeter meter{launched};
    TrafficHistory adapters{{}, std::time(nullptr), ini::File::adapters};
    TrafficHistory mihomo{{}, std::time(nullptr), ini::File::mihomo};
    std::mutex mutex;
    std::condition_variable_any wake;
    bool core = false;
    MemoryReading memory{desktop_memory(), {}, false};
    std::jthread worker;
    void collect() {
        auto totals = read_interfaces();
        auto tcp = machine_tcp();
        auto app = desktop_memory();
        auto state = desktop_core().snapshot();
#ifdef __APPLE__
        if (!state.working_set && state.phase == core::Phase::running)
            state.working_set = resident_memory(state.pid);
#endif
        const auto now = MeterClock::now();
        std::optional<OwnedCounters> reading;
        const bool running = state.phase == core::Phase::running;
        if (running && state.metrics) {
            const auto& m = *state.metrics;
            reading = OwnedCounters{state.instance, {m.download_total, m.upload_total}, m.connections, m.sampled_at};
        }
        std::lock_guard lock(mutex);
        core = running;
        memory = {app, state.working_set, running || state.working_set.has_value()};
        meter.network(now, std::move(totals), tcp);
        meter.core(now, reading);
        adapters.sample(meter.adapters.session, elapsed_seconds());
        mihomo.sample(meter.mihomo.session, elapsed_seconds());
    }
public:
    TrafficFrame display;
    void start() {
        if (worker.joinable()) return;
        worker = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                auto due = MeterClock::now() + std::chrono::seconds(1);
                collect();
                std::unique_lock lock(mutex);
                wake.wait_until(lock, stop, due, [] { return false; });
            }
        });
    }
    Usage publish() {
        std::lock_guard lock(mutex);
        display.stream = core ? meter.mihomo : meter.adapters;
        display.core = core;
        display.memory = memory;
        return (core ? mihomo : adapters).sample(display.stream.session, elapsed_seconds());
    }
    Usage reset() {
        // Reset exactly the source shown at click time even during a handover.
        std::lock_guard lock(mutex);
        const auto bytes = display.core ? meter.mihomo.session : meter.adapters.session;
        return (display.core ? mihomo : adapters).reset(bytes, elapsed_seconds(), std::time(nullptr));
    }
    void close() {
        if (worker.joinable()) {
            worker.request_stop();
            worker.join();
            collect();
        }
        adapters.sample(meter.adapters.session, elapsed_seconds(), true);
        mihomo.sample(meter.mihomo.session, elapsed_seconds(), true);
    }
};

Monitor& monitor() {
    static Monitor instance;
    return instance;
}

std::string megabytes(std::optional<std::uint64_t> bytes) {
    return bytes ? std::format("{:.1f}", double(*bytes) / 1e6) : "—";
}
}

void start_traffic() { monitor().start(); }
int elapsed_seconds() {
    return int(std::chrono::duration_cast<std::chrono::seconds>(MeterClock::now() - launched).count());
}
int next_traffic_tick(int tick) { return std::max(tick + 1, elapsed_seconds()); }
const TrafficFrame& traffic_frame() { return monitor().display; }
Usage current_usage(int) { return monitor().publish(); }
Usage reset_usage(int) { return monitor().reset(); }
void flush_usage() { monitor().close(); }

bool using_core(int) { return traffic_frame().core; }
std::string traffic_source(Language lang, int tick) {
    return using_core(tick) ? "mihomo" : tr(lang, "meter.device");
}
std::string traffic_tip(Language lang, int tick) {
    return tr(lang, using_core(tick) ? "meter.coreHint" : "meter.deviceHint");
}
std::string connections(int) {
    const auto count = traffic_frame().stream.connections;
    return count ? std::to_string(*count) : "—";
}
std::string memory_mb(int) { return megabytes(traffic_frame().memory.total()); }
std::string memory_tip(Language lang, int) {
    const auto& value = traffic_frame().memory;
    return tf(lang, "meter.memory", megabytes(value.app),
              value.running ? megabytes(value.core) + " MB" : tr(lang, "stat.stopped"));
}

} // namespace fc
