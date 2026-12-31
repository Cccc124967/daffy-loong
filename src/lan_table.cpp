#include "lan_table.h"
#include "../core/src/paths.h"

#ifdef __APPLE__
#include <arpa/inet.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#endif
#include "lan_policy.h"
#include <cstddef>
#include <cstring>
#include <memory>
#include <type_traits>
#include <vector>

namespace fc {
namespace {
using namespace lan_detail;

constexpr Address any_v4{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

#ifndef __APPLE__
Address v4(DWORD ip) {
    auto bytes = any_v4;
    std::memcpy(bytes.data() + 12, &ip, 4);
    return bytes;
}

Address v6(const UCHAR* ip) {
    Address bytes;
    std::memcpy(bytes.data(), ip, bytes.size());
    return bytes;
}

#endif
using mihomo::lan::mapped;

bool loopback(const Address& ip) {
    constexpr Address v6_loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return ip == v6_loopback || (mapped(ip) && ip[12] == 127);
}

bool matches_bind(const Address& ip, const std::string& bind) {
    if (loopback(ip)) return false;
    if (bind == "*" || bind == "0.0.0.0" || bind == "[::]")
        return ip == Address{} || ip == any_v4;
    alignas(in6_addr) Address expected = any_v4;
    if (bind.starts_with('[') && bind.ends_with(']')) {
        if (!mihomo::lan::literal(std::string_view(bind).substr(1, bind.size() - 2), true, expected.data()) ||
            mapped(expected)) return false;
    } else if (!mihomo::lan::literal(bind, false, expected.data() + 12)) return false;
    return ip == expected;
}

bool local_peer(const Address& ip) {
    if (!mapped(ip))
        return (ip[0] & 0xfe) == 0xfc || (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80);
    const auto a = ip[12], b = ip[13];
    return a == 10 || (a == 172 && b >= 16 && b <= 31) ||
           (a == 192 && b == 168) || (a == 169 && b == 254);
}

// A TCP handshake can complete before the proxy evaluates its source
// restrictions. Suppress peers that cannot pass the committed IP policy.
struct SourceFilter {
    using Ranges = std::vector<mihomo::lan::Network>;
    Ranges allowed, denied;

    static bool parse(const std::vector<std::string>& entries, Ranges& ranges, bool allowlist) {
        for (const auto& entry : entries) {
            bool host_bits = false;
            auto range = mihomo::lan::parse_network(entry, &host_bits);
            if (!range || host_bits || (allowlist && !range->prefix) ||
                (range->v6 && mapped(range->bytes))) return false;
            ranges.push_back(*range);
        }
        return true;
    }

    bool permits(const Address& ip) const {
        const auto address = std::span<const unsigned char>(ip).subspan(mapped(ip) ? 12 : 0);
        const auto contains = [&](const auto& range) { return mihomo::lan::matches(address, range); };
        return std::ranges::none_of(denied, contains) && std::ranges::any_of(allowed, contains);
    }
};

bool accepts(const TcpRow& listener, const TcpRow& connection) {
    // A dual-stack wildcard can accept both IPv6 and IPv4-mapped clients.
    if (listener.local == Address{}) return true;
    if (listener.local == any_v4) return mapped(connection.local);
    return listener.local == connection.local && listener.local_scope == connection.local_scope;
}

#ifndef __APPLE__
// Only the owner of a matching listener needs a name. A PID reused since the
// beginning of the sample cannot identify the process in that sample.
std::optional<std::wstring> process_image(std::uint32_t pid, FILETIME sampled) {
    const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    FILETIME created{}, exited{}, kernel{}, user{};
    std::array<wchar_t, 32768> path;
    DWORD count = static_cast<DWORD>(path.size());
    const bool ok = GetProcessTimes(process, &created, &exited, &kernel, &user) &&
                    CompareFileTime(&created, &sampled) <= 0 &&
                    QueryFullProcessImageNameW(process, 0, path.data(), &count);
    CloseHandle(process);
    if (!ok || !count || count >= path.size()) return {};
    return std::wstring(path.data(), count);
}

template<bool ipv6>
bool read_tcp(const LanListener& listener, std::vector<TcpRow>& rows) {
    using Table = std::conditional_t<ipv6, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID>;
    using Row = std::remove_extent_t<decltype(Table::table)>;
    constexpr auto header = offsetof(Table, table);
    DWORD bytes = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const auto capacity = bytes;
        if (capacity > 32 * 1024 * 1024) return false;
        auto data = capacity ? std::make_unique_for_overwrite<std::byte[]>(capacity) : nullptr;
        const auto status = GetExtendedTcpTable(data.get(), &bytes, FALSE, ipv6 ? AF_INET6 : AF_INET,
                                               TCP_TABLE_OWNER_PID_ALL, 0);
        if (status == ERROR_INSUFFICIENT_BUFFER) continue;
        if (status != NO_ERROR || !data || bytes < header || bytes > capacity) return false;
        DWORD count;
        std::memcpy(&count, data.get() + offsetof(Table, dwNumEntries), sizeof(count));
        if (count > (bytes - header) / sizeof(Row)) return false;
        for (DWORD i = 0; i < count; ++i) {
            Row r;
            std::memcpy(&r, data.get() + header + i * sizeof(r), sizeof(r));
            if (r.dwOwningPid != listener.pid || ntohs(static_cast<u_short>(r.dwLocalPort)) != listener.port ||
                (r.dwState != MIB_TCP_STATE_LISTEN && r.dwState != MIB_TCP_STATE_ESTAB)) continue;
            TcpRow row{r.dwOwningPid, listener.port, {}, {}};
            if constexpr (ipv6) {
                row.local = v6(r.ucLocalAddr);
                row.local_scope = ntohl(r.dwLocalScopeId);
                if (r.dwState == MIB_TCP_STATE_ESTAB) {
                    row.peer = v6(r.ucRemoteAddr);
                    row.peer_scope = ntohl(r.dwRemoteScopeId);
                }
            } else {
                row.local = v4(r.dwLocalAddr);
                if (r.dwState == MIB_TCP_STATE_ESTAB) row.peer = v4(r.dwRemoteAddr);
            }
            rows.push_back(row);
        }
        return true;
    }
    return false;
}
#endif
} // namespace

std::optional<LanSample> lan_detail::select_clients(const LanListener& listener, std::span<const TcpRow> rows,
                                                   const std::set<Address>& own, const ImageLookup& image) {
    if (!listener.port || !listener.pid || !listener.instance || !listener.applied || own.empty()) return {};
    std::vector<TcpRow> listeners;
    for (const auto& row : rows) {
        if (row.pid == listener.pid && row.port == listener.port && !row.peer &&
            matches_bind(row.local, listener.bind_address)) listeners.push_back(row);
    }
    if (listeners.empty()) return {};
    const auto path = image(listener.pid);
    if (!path || !core::valid_path(*path, false)) return {};
    SourceFilter filter;
    if (listener.allowed.empty() || !filter.parse(listener.allowed, filter.allowed, true) ||
        !filter.parse(listener.denied, filter.denied, false)) return {};
    LanSample result{listener, {}};
    for (const auto& row : rows) {
        if (row.pid != listener.pid || row.port != listener.port || !row.peer ||
            loopback(row.local) || !own.contains(row.local) || !local_peer(*row.peer) ||
            own.contains(*row.peer) || !filter.permits(*row.peer) ||
            std::ranges::none_of(listeners, [&](const TcpRow& l) { return accepts(l, row); })) continue;
        const bool v4_peer = mapped(*row.peer);
        char text[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(v4_peer ? AF_INET : AF_INET6, row.peer->data() + (v4_peer ? 12 : 0),
                       text, sizeof(text))) return {};
        std::string address(text);
        if (!v4_peer && row.peer_scope) address += "%" + std::to_string(row.peer_scope);
        result.clients.insert(std::move(address));
    }
    return result;
}

#ifndef __APPLE__
std::optional<LanSample> read_lan_clients(const LanListener& listener) noexcept try {
    FILETIME sampled{};
    GetSystemTimeAsFileTime(&sampled);
    std::vector<TcpRow> rows;
    if (!listener.port || !listener.pid || !read_tcp<false>(listener, rows) ||
        !read_tcp<true>(listener, rows) || rows.empty()) return {};
    MIB_UNICASTIPADDRESS_TABLE* table = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &table) != NO_ERROR || !table) return {};
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> cleanup(table, FreeMibTable);
    std::set<Address> own;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& ip = table->Table[i].Address;
        if (ip.si_family == AF_INET) own.insert(v4(ip.Ipv4.sin_addr.s_addr));
        else if (ip.si_family == AF_INET6) own.insert(v6(ip.Ipv6.sin6_addr.u.Byte));
    }
    if (own.empty()) return {};
    return lan_detail::select_clients(listener, rows, own, [sampled](auto pid) { return process_image(pid, sampled); });
} catch (...) { return {}; }
#endif
} // namespace fc
