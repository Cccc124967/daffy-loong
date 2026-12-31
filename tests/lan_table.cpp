#include "lan_table.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace fc::lan_detail;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "lan_table.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

Address ip(const char* text) {
    Address value{};
    if (InetPtonA(AF_INET6, text, value.data()) != 1) {
        value = {};
        value[10] = value[11] = 0xff;
        CHECK(InetPtonA(AF_INET, text, value.data() + 12) == 1);
    }
    return value;
}

// Synthetic rows and image names only. Never inspect the host's TCP table.
int main() try {
    const auto local = ip("192.168.1.13"), client = ip("192.168.1.22"), other = ip("10.0.0.2");
    const auto local6 = ip("fd00::13");
    const std::set<Address> own{local, local6, other};
    std::set<std::uint32_t> looked_up;
    const auto image = [&](std::uint32_t pid) -> std::optional<std::wstring> {
        looked_up.insert(pid);
        if (pid == 1) return L"C:\\app\\MIHOMO-amd64.exe";
        if (pid == 2) return L"C:\\mihomo.exe";
        if (pid == 3) return L"C:\\app\\mihomoCopy.exe";
        return {};
    };
    std::vector<TcpRow> rows{
        {3, 7890, other, {}}, {4, 7891, local, {}}, {1, 7890, local, client}
    };
    fc::LanListener listener{1, 7890, 11, 1, "192.168.1.13",
                             {"192.168.0.0/16", "172.16.0.0/12", "fc00::/7", "fe80::/10"}, {}};
    auto sample = [&] { looked_up.clear(); return select_clients(listener, rows, own, image); };
    CHECK(!sample() && looked_up.empty());
    rows.push_back({1, 7890, ip("127.0.0.1"), {}});
    CHECK(!sample()); // A separate local-only proxy cannot confirm LAN.
    rows.push_back({1, 7890, local, {}});
    CHECK(sample() == fc::LanSample{listener, {"192.168.1.22"}});
    rows.insert(rows.end(), {
        {3, 7890, other, ip("10.0.0.1")}, {1, 7890, other, ip("172.16.1.2")},
        {1, 7891, local, ip("10.0.0.3")}, {1, 7890, local, ip("::ffff:192.168.1.22")},
        {1, 7890, local, local}, {1, 7890, local, other}, {1, 7890, local, ip("127.0.0.1")},
        {1, 7890, local, ip("8.8.8.8")}, {1, 7890, local, ip("172.32.0.1")},
        {1, 7890, local, ip("224.0.0.1")}, {1, 7890, local, ip("255.255.255.255")},
        {1, 7890, local6, ip("fd00::1")}
    });
    CHECK(sample() == fc::LanSample{listener, {"192.168.1.22"}});
    listener.bind_address = "*";
    CHECK(!sample());
    rows.push_back({1, 7890, ip("0.0.0.0"), {}});
    CHECK(sample() == fc::LanSample{listener, {"172.16.1.2", "192.168.1.22"}});
    rows.insert(rows.end(), {
        {1, 7890, {}, {}}, {1, 7890, local6, ip("fe80::1"), 0, 3},
        {1, 7890, local6, ip("ff02::1")}, {1, 7890, local6, ip("::1")},
        {1, 7890, local6, ip("2001:db8::1")}, {1, 7890, local6, local6}
    });
    const auto all = fc::LanSample{listener, {"172.16.1.2", "192.168.1.22", "fd00::1", "fe80::1%3"}};
    CHECK(sample() == all);
    rows.insert(rows.end(), {{2, 7890, other, {}}, {2, 7890, other, ip("192.168.1.4")},
                            {4, 7890, local, {}}, {1, 7890, ip("127.0.0.1"), ip("192.168.2.2")},
                            {1, 7890, local, ip("10.10.0.3")}});
    CHECK(sample() == all && looked_up == std::set<std::uint32_t>{1});
    listener.denied = {"192.168.1.16/28", "fd00::1/128"};
    CHECK(sample() == fc::LanSample{listener, {"172.16.1.2", "fe80::1%3"}});
    listener.allowed = {"192.168.1.22/32", "fc00::/7"};
    listener.denied = {"fd00::/8"};
    CHECK(sample() == fc::LanSample{listener, {"192.168.1.22"}});
    listener.denied = {"::/0"};
    CHECK(sample() == fc::LanSample{listener, {"192.168.1.22"}});
    listener.bind_address = "[fd00::13]";
    CHECK(!sample()); // A wildcard socket cannot stand in for a fixed binding.
    rows.push_back({1, 7890, local6, {}});
    CHECK(sample() == fc::LanSample{listener, {}});
    listener.denied.clear();
    CHECK(sample() == fc::LanSample{listener, {"fd00::1"}});
    listener.denied = {"invalid"};
    CHECK(!sample());
    listener = all.listener;
    listener.allowed.clear();
    CHECK(!sample());
    listener = all.listener;
    listener.bind_address = "192.168.1.13";
    listener.pid = 4;
    CHECK(!sample() && looked_up == std::set<std::uint32_t>{4}); // Process image unavailable.
    rows = {{2, 7890, local, {}}};
    listener.pid = 2;
    CHECK(sample() == fc::LanSample{listener, {}});
    listener.applied = 0;
    CHECK(!sample());
    listener.applied = 1;
    listener.port = 0;
    CHECK(!sample());
    std::cout << "PASS isolated LAN listener and proxy client filtering\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
