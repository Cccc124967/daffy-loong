#pragma once
#include "diagnostic_listener.h"
#include <winsock2.h>
#include <iphlpapi.h>
#include <cstddef>
#include <type_traits>

namespace fc::diag {

// Feed the same PID check from both the desktop and the independent probe.
// On Windows a dual-stack socket can appear only in the IPv6 table.
template<bool ipv6>
bool collect_proxy_listeners(LoopbackClaim& claim) {
    using Table = std::conditional_t<ipv6, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID>;
    using Row = std::remove_extent_t<decltype(Table::table)>;
    constexpr auto header = offsetof(Table, table);
    DWORD bytes = 0;
    std::vector<std::byte> data;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const auto status = GetExtendedTcpTable(data.data(), &bytes, FALSE, ipv6 ? AF_INET6 : AF_INET,
                                                TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (status == ERROR_INSUFFICIENT_BUFFER && bytes && bytes <= 32 * 1024 * 1024) {
            data.resize(bytes);
            continue;
        }
        if (status != NO_ERROR || bytes < header || bytes > data.size()) return false;
        DWORD count = 0;
        std::memcpy(&count, data.data() + offsetof(Table, dwNumEntries), sizeof(count));
        if (count > (bytes - header) / sizeof(Row)) return false;
        for (DWORD i = 0; i < count; ++i) {
            Row row;
            std::memcpy(&row, data.data() + header + i * sizeof(row), sizeof(row));
            const auto port = ntohs(static_cast<u_short>(row.dwLocalPort));
            if (port != claim.port) continue;
            Listener entry{port, ipv6 ? 6 : 4, Listener::tcp};
            if constexpr (ipv6) std::memcpy(entry.address.data(), row.ucLocalAddr, 16);
            else std::memcpy(entry.address.data(), &row.dwLocalAddr, 4);
            claim.observe(entry, row.dwOwningPid);
            if (claim.conflict) return false;
        }
        return true;
    }
    return false;
}

inline bool owns_proxy_listener(unsigned pid, unsigned port, bool lan) {
    LoopbackClaim claim{pid, port, lan};
    return pid && port && port <= 65535 && collect_proxy_listeners<false>(claim) &&
           (!lan || collect_proxy_listeners<true>(claim)) && claim.valid();
}

} // namespace fc::diag
