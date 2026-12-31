#include "traffic_meter.h"

#include <iostream>
#include <stdexcept>
using namespace std::chrono_literals;
using namespace fc;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error(#__VA_ARGS__); } while(false)

int main() try {
    auto start = MeterClock::time_point{};
    TrafficMeter m(start);
    m.network(start, AdapterTotals{{1, {9000, 8000}}, {2, {6000, 5000}}}, 42);
    CHECK(m.adapters.session == TrafficBytes{});
    CHECK(m.adapters.connections == 42u);
    m.network(start + 2s, AdapterTotals{{1, {10000, 8700}}, {2, {6200, 5100}}}, 9);
    CHECK(m.adapters.session == TrafficBytes{1200, 800});
    CHECK(m.adapters.series.back().down == 600 && m.adapters.series.back().up == 400);
    m.network(start + 3s, AdapterTotals{{1, {10, 5}}, {3, {70000, 60000}}}, {});
    CHECK(m.adapters.session == TrafficBytes{1200, 800} && !m.adapters.connections);
    m.network(start + 4s, {}, 3);
    CHECK(!m.adapters.available);
    m.network(start + 5s, AdapterTotals{{1, {50, 25}}, {2, {20000, 10000}}}, 1);
    CHECK(m.adapters.session == TrafficBytes{1240, 820});
    CHECK(m.adapters.series.back().down == 20 && m.adapters.series.back().up == 10);
    m.core(start, OwnedCounters{1, {2000, 1000}, 2, start});
    CHECK(m.mihomo.session == TrafficBytes{2000, 1000} && m.mihomo.series.back().down == 0);
    m.core(start + 1s, OwnedCounters{1, {2100, 1050}, 1, start + 500ms});
    CHECK(m.mihomo.series.back().down == 200 && m.mihomo.series.back().up == 100);
    m.core(start + 2s, OwnedCounters{1, {2100, 1050}, 1, start + 500ms});
    CHECK(m.mihomo.series.size() == 2);
    m.core(start + 3s, std::nullopt);
    CHECK(!m.mihomo.available && !m.mihomo.connections);
    m.core(start + 4s, OwnedCounters{1, {2200, 1150}, 7, start + 3s});
    CHECK(m.mihomo.series.back().down == 40 && m.mihomo.connections == 7u);
    m.core(start + 8s, OwnedCounters{1, {2200, 1150}, 7, start + 3s});
    CHECK(!m.mihomo.available);
    m.core(start + 9s, OwnedCounters{2, {12, 13}, 1, start + 9s});
    CHECK(m.mihomo.session == TrafficBytes{2212, 1163});
    CHECK(m.mihomo.series.back().down == 0);
    CHECK(m.adapters.session == TrafficBytes{1240, 820});
    for (int i = 10; i < 5000; ++i) {
        m.network(start + std::chrono::seconds(i), AdapterTotals{{1, {50, 25}}}, 1);
    }
    CHECK(m.adapters.series.size() == 3601);
    CHECK(MemoryReading{100, 60, true}.total() == 160u);
    CHECK(MemoryReading{100, {}, false}.total() == 100u);
    CHECK(!MemoryReading{100, {}, true}.total());
    CHECK(!MemoryReading{{}, 60, true}.total());
    CHECK(add_bytes(UINT64_MAX - 1, 42) == UINT64_MAX);
    // Never read or overwrite the running user's counters.
    auto temp = std::filesystem::temp_directory_path() /
                ("fc-meter-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64()));
    CHECK(std::filesystem::create_directory(temp));
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", temp.c_str()));
    auto now = std::time(nullptr);
    CHECK(ini::write(ini::File::stats, "[stats]\nsince=1\ndownload_bytes=8420000000\nupload_bytes=1760000000\n"));
    TrafficHistory nic({}, now, ini::File::adapters), child({}, now, ini::File::mihomo);
    CHECK(nic.sample({}, 0).total == TrafficBytes{} && child.sample({}, 0).total == TrafficBytes{});
    CHECK(nic.sample(m.adapters.session, 1, true).total == m.adapters.session);
    CHECK(child.sample(m.mihomo.session, 1, true).total == m.mihomo.session);
    CHECK(child.reset(m.mihomo.session, 2, now).total == TrafficBytes{});
    CHECK(TrafficHistory({}, now, ini::File::adapters).sample({}, 0).total == m.adapters.session);
    CHECK(TrafficHistory({}, now, ini::File::mihomo).sample({}, 0).total == TrafficBytes{});
    CHECK(ini::read(ini::File::stats)->at("download_bytes") == "8420000000");
    for (auto f : {ini::File::stats, ini::File::adapters, ini::File::mihomo})
        std::filesystem::remove(ini::path(f));
    std::filesystem::remove(ini::path(ini::File::stats).parent_path());
    std::filesystem::remove(temp);
    std::cout << "PASS live traffic sources, restarts, samples, memory and isolated totals\n";
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
