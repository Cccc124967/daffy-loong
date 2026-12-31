#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include "windows_conflicts.h"
#include "conflict_routes.h"
#include <fc/health_timing.h>

#include <cstring>
#include <map>
#include <memory>
#include <utility>

namespace fc::core::conflict {
namespace {
using namespace routing;

struct Family {
    bool connected = false, defaults = false;
    std::uint32_t metric = 0;
};
struct AdapterInfo {
    std::uint32_t index;
    Link link;
    Family v4{}, v6{};
};
using Adapters = std::map<std::uint64_t, AdapterInfo>;

Link classify(const MIB_IF_ROW2& nic) noexcept {
    if (nic.InterfaceAndOperStatusFlags.HardwareInterface) return Link::physical;
    if (nic.Type == IF_TYPE_TUNNEL ||
        (nic.Type == IF_TYPE_PROP_VIRTUAL && nic.MediaType == NdisMediumIP)) return Link::tunnel;
    if (nic.Type == IF_TYPE_PPP) return Link::point_to_point;
    return Link::other;
}

bool collect_links(Adapters& adapters) {
    health::Span span("win.links");
    MIB_IF_TABLE2* links = nullptr;
    if (GetIfTable2(&links) != NO_ERROR || !links) return false;
    std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> own_links(links, FreeMibTable);
    for (ULONG i = 0; i < links->NumEntries; ++i) {
        const auto& row = links->Table[i];
        if (!row.InterfaceLuid.Value || !row.InterfaceIndex || row.Type == IF_TYPE_SOFTWARE_LOOPBACK ||
            row.OperStatus != IfOperStatusUp || row.AdminStatus != NET_IF_ADMIN_STATUS_UP ||
            row.InterfaceAndOperStatusFlags.FilterInterface) continue;
        adapters.emplace(row.InterfaceLuid.Value, AdapterInfo{row.InterfaceIndex, classify(row)});
    }
    MIB_IPINTERFACE_TABLE* ips = nullptr;
    if (GetIpInterfaceTable(AF_UNSPEC, &ips) != NO_ERROR || !ips) return false;
    std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> own_ips(ips, FreeMibTable);
    for (ULONG i = 0; i < ips->NumEntries; ++i) {
        const auto& row = ips->Table[i];
        if (!row.Connected || (row.Family != AF_INET && row.Family != AF_INET6)) continue;
        const auto found = adapters.find(row.InterfaceLuid.Value);
        if (found == adapters.end()) continue;
        auto& nic = found->second;
        if (row.InterfaceIndex != nic.index) return false; // interface changed during the snapshot
        auto& family = row.Family == AF_INET ? nic.v4 : nic.v6;
        family = {true, !row.DisableDefaultRoutes, row.Metric};
    }
    return true;
}

Address address(const SOCKADDR_INET& ip) noexcept {
    Address out;
    out.v6 = ip.si_family == AF_INET6;
    if (out.v6) std::memcpy(out.bytes.data(), &ip.Ipv6.sin6_addr, sizeof(IN6_ADDR));
    else std::memcpy(out.bytes.data(), &ip.Ipv4.sin_addr, sizeof(IN_ADDR));
    return out;
}

bool collect_routes(const Adapters& adapters, std::vector<Route>& rows) {
    health::Span span("win.routes");
    MIB_IPFORWARD_TABLE2* table = nullptr;
    const auto rc = GetIpForwardTable2(AF_UNSPEC, &table);
    if (rc == ERROR_NOT_FOUND) return true;
    if (rc != NO_ERROR || !table) return false;
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> owner(table, FreeMibTable);
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& r = table->Table[i];
        if (r.Loopback || !r.ValidLifetime) continue;
        const auto found = adapters.find(r.InterfaceLuid.Value);
        if (found == adapters.end()) continue;
        const auto& nic = found->second;
        if (nic.index != r.InterfaceIndex) return false;
        const auto& prefix = r.DestinationPrefix;
        const auto af = prefix.Prefix.si_family;
        if (af != AF_INET && af != AF_INET6) continue;
        const auto& ip = af == AF_INET ? nic.v4 : nic.v6;
        if (!ip.connected || (!prefix.PrefixLength && !ip.defaults)) continue;
        rows.push_back({address(prefix.Prefix), prefix.PrefixLength, found->first, nic.link,
                        r.Metric, ip.metric});
    }
    return true;
}

bool collect_dns(const Adapters& adapters, std::vector<Dns>& servers) {
    health::Span span("win.dns");
    // Only numeric addresses, never adapter names, suffixes or DNS lookups.
    constexpr ULONG flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST |
                            GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG bytes = 16 * 1024;
    std::vector<ULONG64> storage;
    for (int attempt = 0; attempt < 3 && bytes && bytes <= 8 * 1024 * 1024; ++attempt) {
        storage.resize((bytes + sizeof(ULONG64) - 1) / sizeof(ULONG64));
        auto* head = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        const auto rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, head, &bytes);
        if (rc == ERROR_BUFFER_OVERFLOW) continue;
        if (rc == ERROR_NO_DATA) return adapters.empty();
        if (rc != NO_ERROR) return false;
        for (auto* nic = head; nic; nic = nic->Next) {
            if (nic->OperStatus != IfOperStatusUp) continue;
            const auto found = adapters.find(nic->Luid.Value);
            if (found == adapters.end()) continue;
            const auto& link = found->second;
            for (auto* item = nic->FirstDnsServerAddress; item; item = item->Next) {
                const auto& value = item->Address;
                if (!value.lpSockaddr || value.iSockaddrLength < static_cast<int>(sizeof(ADDRESS_FAMILY)))
                    return false;
                const auto af = value.lpSockaddr->sa_family;
                if (af != AF_INET && af != AF_INET6) continue;
                const bool v6 = af == AF_INET6;
                if (!(v6 ? link.v6 : link.v4).connected) continue;
                if ((v6 ? nic->Ipv6IfIndex : nic->IfIndex) != link.index) return false;
                const auto size = v6 ? sizeof(SOCKADDR_IN6) : sizeof(SOCKADDR_IN);
                if (value.iSockaddrLength < static_cast<int>(size)) return false;
                SOCKADDR_INET ip{};
                std::memcpy(&ip, value.lpSockaddr, size);
                servers.push_back({address(ip), found->first, link.link});
            }
        }
        return true;
    }
    return false;
}
} // namespace

Routes inspect_windows_routes(const Target& target) {
    health::Span span("win.network");
    Adapters adapters;
    if (!collect_links(adapters)) return {};
    std::vector<Route> rows;
    std::vector<Dns> servers;
    const bool routes_ok = collect_routes(adapters, rows);
    const bool dns_ok = collect_dns(adapters, servers);
    if (!routes_ok) rows.clear();
    if (!dns_ok) servers.clear();
    auto out = health::timed("win.assess", [&] { return assess(target, std::move(rows), servers); });
    out.known = routes_ok;
    out.dns_known = dns_ok;
    if (!routes_ok) out.uplink_mismatch = out.own_tun_missing = false;
    return out;
}

} // namespace fc::core::conflict
