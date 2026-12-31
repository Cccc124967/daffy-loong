#include "windows_detail.h"

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netcon.h>
#include <wrl/client.h>

#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace fc::hotspot::detail {
namespace {

using Microsoft::WRL::ComPtr;

// Normalize both the ICS BSTR and the IP Helper binary GUID without treating
// a malformed string as a COM ProgID. A missing identity is never a match.
std::string identifier(std::wstring_view raw, Error source) {
    if (raw.size() == 38 && raw.front() == L'{' && raw.back() == L'}') raw = raw.substr(1, 36);
    if (raw.size() != 36) throw Status{source, ERROR_INVALID_DATA};
    std::string id;
    id.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        auto c = raw[i];
        if (c >= L'A' && c <= L'F') c += L'a' - L'A';
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? c != L'-' : !((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f')))
            throw Status{source, ERROR_INVALID_DATA};
        id.push_back(static_cast<char>(c));
    }
    if (id == "00000000-0000-0000-0000-000000000000") throw Status{source, ERROR_INVALID_DATA};
    return id;
}

std::string utf8(std::wstring_view name) {
    if (name.empty()) return {};
    const int length = static_cast<int>(name.size()); // bounded by IF_MAX_STRING_SIZE
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), length,
                                          nullptr, 0, nullptr, nullptr);
    if (!count) throw Status{Error::adapter_query, GetLastError()};
    std::string out(count, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), length,
                             out.data(), count, nullptr, nullptr))
        throw Status{Error::adapter_query, GetLastError()};
    return out;
}

void read_adapters(Network& network) {
    MIB_IF_TABLE2* interfaces = nullptr;
    auto code = GetIfTable2(&interfaces);
    if (code != NO_ERROR) throw Status{Error::adapter_query, code};
    std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> rows(interfaces, &FreeMibTable);
    if (!rows || !rows->NumEntries) throw Status{Error::adapter_query, ERROR_NO_DATA};

    MIB_UNICASTIPADDRESS_TABLE* addresses = nullptr;
    code = GetUnicastIpAddressTable(AF_INET, &addresses);
    if (code != NO_ERROR) throw Status{Error::adapter_query, code};
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> ips(addresses, &FreeMibTable);
    if (!ips) throw Status{Error::adapter_query, ERROR_NO_DATA};

    std::map<ULONG64, std::size_t> by_luid;
    std::set<std::string> ids;
    for (ULONG i = 0; i < rows->NumEntries; ++i) {
        const auto& row = rows->Table[i];
        if (row.InterfaceAndOperStatusFlags.FilterInterface) continue;
        wchar_t guid[39]{};
        if (StringFromGUID2(row.InterfaceGuid, guid, 39) != 39)
            throw Status{Error::adapter_query, ERROR_INVALID_DATA};
        Adapter adapter;
        adapter.id = identifier(guid, Error::adapter_query);
        if (!ids.insert(adapter.id).second ||
            !by_luid.emplace(row.InterfaceLuid.Value, network.adapters.size()).second)
            throw Status{Error::unstable, ERROR_DUP_NAME};
        adapter.name = utf8(row.Alias);
        adapter.index = row.InterfaceIndex;
        adapter.luid = row.InterfaceLuid.Value;
        adapter.if_type = row.Type;
        adapter.up = row.OperStatus == IfOperStatusUp && row.AdminStatus == NET_IF_ADMIN_STATUS_UP;
        adapter.physical = row.InterfaceAndOperStatusFlags.HardwareInterface != 0;
        adapter.wifi = row.Type == IF_TYPE_IEEE80211 || row.MediaType == NdisMediumNative802_11 ||
                       row.PhysicalMediumType == NdisPhysicalMediumNative802_11 ||
                       row.PhysicalMediumType == NdisPhysicalMediumWirelessLan;
        // Wintun advertises IF_TYPE_PROP_VIRTUAL + NdisMediumIP. A mutable
        // interface name is never evidence that this is the requested TUN.
        adapter.tunnel = !adapter.physical && !adapter.wifi &&
                         (row.Type == IF_TYPE_TUNNEL ||
                          (row.Type == IF_TYPE_PROP_VIRTUAL && row.MediaType == NdisMediumIP));
        network.adapters.push_back(std::move(adapter));
    }
    // Sort pairs together so the prefix never migrates to a different IP.
    using Address = std::pair<std::string, std::uint8_t>;
    std::vector<std::vector<Address>> by_adapter(network.adapters.size());
    for (ULONG i = 0; i < ips->NumEntries; ++i) {
        const auto& row = ips->Table[i];
        if (row.Address.si_family != AF_INET || row.DadState != IpDadStatePreferred) continue;
        const auto found = by_luid.find(row.InterfaceLuid.Value);
        if (found == by_luid.end()) continue;
        auto& adapter = network.adapters[found->second];
        if (adapter.index != row.InterfaceIndex) throw Status{Error::unstable, ERROR_RETRY};
        char address[INET_ADDRSTRLEN]{};
        if (!InetNtopA(AF_INET, &row.Address.Ipv4.sin_addr, address, sizeof(address)))
            throw Status{Error::adapter_query, WSAGetLastError()};
        by_adapter[found->second].emplace_back(address, row.OnLinkPrefixLength);
    }
    for (std::size_t i = 0; i < by_adapter.size(); ++i) {
        std::ranges::sort(by_adapter[i]);
        for (auto& [address, prefix] : by_adapter[i]) {
            network.adapters[i].ipv4.push_back(std::move(address));
            network.adapters[i].ipv4_prefix.push_back(prefix);
        }
    }
    std::ranges::sort(network.adapters, {}, &Adapter::id);
}

void check_ics(HRESULT hr) {
    if (hr == E_ACCESSDENIED) throw Status{Error::access_denied, hr};
    if (hr != S_OK) throw Status{Error::sharing_query, hr};
}

// Several of these COM getters have nullable [out] pointers. Reject a
// success with no object just as strictly as a failed HRESULT.
template<class T, class F>
ComPtr<T> get_object(F call) {
    ComPtr<T> result;
    check_ics(call(result.GetAddressOf()));
    if (!result) throw Status{Error::sharing_query, E_POINTER};
    return result;
}

struct ConnectionItem {
    VARIANT value{};
    ~ConnectionItem() { VariantClear(&value); }
};

void read_sharing(Network& network) {
    auto manager = get_object<INetSharingManager>([](auto** out) {
        return CoCreateInstance(__uuidof(NetSharingManager), nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(out));
    });
    VARIANT_BOOL installed = VARIANT_FALSE;
    check_ics(manager->get_SharingInstalled(&installed));
    if (!installed) throw Status{Error::unavailable, ERROR_NOT_SUPPORTED};
    auto all = get_object<INetSharingEveryConnectionCollection>([&](auto** out) {
        return manager->get_EnumEveryConnection(out);
    });
    long count = 0;
    check_ics(all->get_Count(&count));
    if (count <= 0) throw Status{Error::sharing_query, ERROR_NO_DATA};
    auto enumerator = get_object<IUnknown>([&](auto** out) { return all->get__NewEnum(out); });
    auto items = get_object<IEnumVARIANT>([&](auto** out) {
        return enumerator->QueryInterface(IID_PPV_ARGS(out));
    });

    // Check the complete collection even for disconnected adapters. Ignoring
    // a failed item could make another application's sharing look unowned.
    std::set<std::string> seen;
    for (;;) {
        ConnectionItem item;
        ULONG fetched = 0;
        const HRESULT hr = items->Next(1, &item.value, &fetched);
        if (hr == S_FALSE && fetched == 0) break;
        check_ics(hr);
        if (fetched != 1 || seen.size() >= static_cast<std::size_t>(count))
            throw Status{Error::unstable, ERROR_RETRY};
        IUnknown* object = nullptr;
        if (item.value.vt == VT_UNKNOWN) object = item.value.punkVal;
        if (item.value.vt == VT_DISPATCH) object = item.value.pdispVal;
        if (!object) throw Status{Error::sharing_query, DISP_E_TYPEMISMATCH};
        auto connection = get_object<INetConnection>([&](auto** out) {
            return object->QueryInterface(IID_PPV_ARGS(out));
        });
        auto props = get_object<INetConnectionProps>([&](auto** out) {
            return manager->get_NetConnectionProps(connection.Get(), out);
        });
        BSTR raw = nullptr;
        const HRESULT read_id = props->get_Guid(&raw);
        std::unique_ptr<OLECHAR, decltype(&SysFreeString)> guid(raw, &SysFreeString);
        check_ics(read_id);
        if (!guid) throw Status{Error::sharing_query, E_POINTER};
        auto id = identifier({guid.get(), SysStringLen(guid.get())}, Error::sharing_query);
        if (!seen.insert(id).second) throw Status{Error::unstable, ERROR_DUP_NAME};
        auto sharing = get_object<INetSharingConfiguration>([&](auto** out) {
            return manager->get_INetSharingConfigurationForINetConnection(connection.Get(), out);
        });
        VARIANT_BOOL enabled = VARIANT_FALSE;
        check_ics(sharing->get_SharingEnabled(&enabled));
        if (!enabled) continue;
        SHARINGCONNECTIONTYPE role{};
        check_ics(sharing->get_SharingConnectionType(&role));
        if (role == ICSSHARINGTYPE_PUBLIC) network.shared_public.push_back(std::move(id));
        else if (role == ICSSHARINGTYPE_PRIVATE) network.shared_private.push_back(std::move(id));
        else throw Status{Error::sharing_query, ERROR_INVALID_DATA};
    }
    long final_count = 0;
    check_ics(all->get_Count(&final_count));
    if (count != final_count || seen.size() != static_cast<std::size_t>(count))
        throw Status{Error::unstable, ERROR_RETRY};
    std::ranges::sort(network.shared_public);
    std::ranges::sort(network.shared_private);
}

class WindowsSharing final : public Sharing {
public:
    Result<Network> snapshot() override {
        try {
            Network result;
            read_adapters(result);
            read_sharing(result);
            return {{}, std::move(result)};
        } catch (Status failure) {
            return {failure, {}};
        } catch (const std::bad_alloc&) {
            return {{Error::internal, E_OUTOFMEMORY}, {}};
        }
    }
};

} // namespace

std::unique_ptr<Sharing> make_windows_sharing() {
    return std::make_unique<WindowsSharing>();
}

} // namespace fc::hotspot::detail
