#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <fc/network_lock.h>
#include "windows_conditions.h"
#include "windows_store.h"

#include <utility>

namespace fc::strict::win {
namespace {
Status error(Error code, DWORD rc) noexcept {
    if (rc == ERROR_ACCESS_DENIED || rc == static_cast<DWORD>(E_ACCESSDENIED)) code = Error::access_denied;
    return {code, rc};
}

template<class T> struct WfpData {
    T* value = nullptr;
    WfpData() = default;
    WfpData(const WfpData&) = delete;
    WfpData& operator=(const WfpData&) = delete;
    ~WfpData() {
        void* data = value;
        if (data) FwpmFreeMemory0(&data);
    }
};

// One controller for the whole computer, including the local recovery utility.
// No thread owns the mutex. The last handle disappearing releases the name.
class Ownership {
    HANDLE handle_ = nullptr;
public:
    bool held() const noexcept { return handle_ != nullptr; }
    Status acquire() noexcept {
        if (handle_) return {};
        auto h = CreateMutexW(nullptr, FALSE, L"Global\\FuckingClash.Strict.23344afc-46cc-4bdf-8ad6-11ddc8df55ce");
        auto rc = GetLastError();
        if (!h) return error(Error::busy, rc);
        if (rc == ERROR_ALREADY_EXISTS) {
            CloseHandle(h);
            return {Error::busy, rc};
        }
        handle_ = h;
        return {};
    }
    void release() noexcept { if (handle_) CloseHandle(std::exchange(handle_, nullptr)); }
    ~Ownership() { release(); }
};

Status check_link(std::uint64_t luid, bool tun, UINT32& index) {
    if (!luid) return {Error::invalid_policy};
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luid;
    auto rc = GetIfEntry2(&row);
    if (rc != NO_ERROR) return error(Error::interface_lost, rc);
    if (row.OperStatus != IfOperStatusUp || row.AdminStatus != NET_IF_ADMIN_STATUS_UP ||
        row.InterfaceAndOperStatusFlags.FilterInterface) return {Error::interface_lost};
    const bool physical = row.InterfaceAndOperStatusFlags.HardwareInterface != 0;
    if (!row.InterfaceIndex || row.InterfaceLuid.Value != luid) return {Error::interface_lost};
    index = row.InterfaceIndex;
    // Never accept a general tunneling device such as 6to4 or Teredo.
    const bool tunnel = !physical && row.Type == IF_TYPE_PROP_VIRTUAL && row.MediaType == NdisMediumIP;
    return (tun ? tunnel : physical) ? Status{} : Status{Error::interface_lost};
}

struct Interfaces {
    UINT32 uplink = 0, tun = 0, ap = 0;
    UINT32 index(const Permit& rule) const noexcept {
        if (rule.match == Match::loopback || rule.match == Match::control ||
            (rule.layer != Layer::transport && rule.layer != Layer::packet)) return 0;
        if (rule.match == Match::service) return ap;
        return rule.match == Match::peer || rule.match == Match::direct ? uplink : tun;
    }
};

Status check_hotspot(const HotspotPath& path, Interfaces& links) {
    if (path.tun_index != links.tun || path.private_index == links.uplink)
        return {Error::hotspot_mismatch};
    MIB_IF_ROW2 ap{};
    ap.InterfaceLuid.Value = path.private_luid;
    auto rc = GetIfEntry2(&ap);
    if (rc != NO_ERROR) return error(Error::interface_lost, rc);
    const bool wifi = ap.Type == IF_TYPE_IEEE80211 || ap.MediaType == NdisMediumNative802_11 ||
        ap.PhysicalMediumType == NdisPhysicalMediumNative802_11 ||
        ap.PhysicalMediumType == NdisPhysicalMediumWirelessLan;
    if (!wifi || ap.InterfaceAndOperStatusFlags.HardwareInterface ||
        ap.InterfaceAndOperStatusFlags.FilterInterface || ap.OperStatus != IfOperStatusUp ||
        ap.AdminStatus != NET_IF_ADMIN_STATUS_UP || ap.InterfaceLuid.Value != path.private_luid ||
        ap.InterfaceIndex != path.private_index) return {Error::hotspot_mismatch};
    MIB_UNICASTIPADDRESS_ROW address{};
    address.InterfaceLuid = ap.InterfaceLuid;
    address.Address.Ipv4.sin_family = AF_INET;
    if (InetPtonA(AF_INET, path.gateway.c_str(), &address.Address.Ipv4.sin_addr) != 1)
        return {Error::hotspot_mismatch};
    rc = GetUnicastIpAddressEntry(&address);
    if (rc != NO_ERROR) return error(Error::interface_lost, rc);
    if (address.DadState != IpDadStatePreferred || address.OnLinkPrefixLength != path.prefix ||
        address.InterfaceIndex != path.private_index || address.InterfaceLuid.Value != path.private_luid)
        return {Error::hotspot_mismatch};
    links.ap = ap.InterfaceIndex;
    return {};
}

// Local-address ownership alone is insufficient if another IP interface may
// send traffic using the tunnel's source address. Refuse such configurations.
Status check_strong_host() {
    MIB_IPINTERFACE_TABLE* table = nullptr;
    const auto rc = GetIpInterfaceTable(AF_UNSPEC, &table);
    if (rc != NO_ERROR) return error(Error::interface_lost, rc);
    if (!table) return {Error::interface_lost};
    bool valid = table->NumEntries != 0;
    for (ULONG i = 0; i < table->NumEntries && valid; ++i) {
        const auto& row = table->Table[i];
        if (row.InterfaceLuid.Info.IfType != IF_TYPE_SOFTWARE_LOOPBACK && row.WeakHostSend)
            valid = false;
    }
    FreeMibTable(table);
    return valid ? Status{} : Status{Error::weak_host};
}

// Never accept an arbitrary interface as the "TUN" exemption. Build the
// canonical policy again at the privilege boundary before opening a session.
Status verify_plan(const Plan& input, Interfaces& links, bool creating_tun = false) {
    const auto verified = verified_links(input);
    if (!verified.ok()) return verified.status;
    const auto& p = verified.value;
    if (!p.uplink_luid) return {}; // Exact control-only plan, image checks still apply at install.
    if (auto s = check_link(p.uplink_luid, false, links.uplink); !s.ok()) return s;
    // A new TUN has no LUID until the core creates it. Existing weak-host
    // interfaces can still be rejected before the persistent block is armed.
    if (!p.tun_luid) return creating_tun || input.allow_direct ? check_strong_host() : Status{};
    if (auto s = check_link(p.tun_luid, true, links.tun); !s.ok()) return s;
    if (input.hotspot) {
        if (auto s = check_hotspot(*input.hotspot, links); !s.ok()) return s;
    }
    return check_strong_host();
}

Status application_id(const std::wstring& path, WfpData<FWP_BYTE_BLOB>& app) {
    // Only accept the validated local executable on a fixed drive.
    if (GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED) return {Error::app_identity};
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) return error(Error::app_identity, GetLastError());
    if (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return {Error::app_identity};
    const auto rc = FwpmGetAppIdFromFileName0(path.c_str(), &app.value);
    if (rc != ERROR_SUCCESS) return error(Error::app_identity, rc);
    if (!app.value || !app.value->size || !app.value->data) return {Error::app_identity};
    return {};
}

struct Transaction {
    HANDLE engine;
    bool active = false;
    Status begin() noexcept {
        auto rc = FwpmTransactionBegin0(engine, 0);
        if (rc != ERROR_SUCCESS) return error(Error::wfp_transaction, rc);
        active = true;
        return {};
    }
    Status commit() noexcept {
        auto rc = FwpmTransactionCommit0(engine);
        if (rc != ERROR_SUCCESS) return error(Error::wfp_transaction, rc);
        active = false;
        return {};
    }
    ~Transaction() { if (active) FwpmTransactionAbort0(engine); }
};

class WindowsFirewall final : public Firewall {
    const bool desktop_;
    Ownership exclusive_;
    HANDLE dynamic_ = nullptr;
    Plan active_;
    std::vector<UINT64> ids_;
    std::vector<UINT8> app_;

    Status open() {
        if (dynamic_) return {};
        FWPM_SESSION0 session{};
        // A fixed key prevents premature recovery during RPC rundown of the
        // previous controller. BFE refuses a duplicate active session.
        session.sessionKey = {0x4019d239, 0x32af, 0x4191, {0x83,0x47,0x85,0x2c,0xff,0xd5,0x8a,0xa9}};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 2000;
        HANDLE opened = nullptr;
        auto rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &opened);
        if (rc == static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) return error(Error::busy, rc);
        if (rc == ERROR_SUCCESS) dynamic_ = opened;
        return rc == ERROR_SUCCESS ? Status{} : error(Error::wfp_open, rc);
    }

public:
    explicit WindowsFirewall(bool desktop = false) : desktop_(desktop) {}
    ~WindowsFirewall() override { close(); }

    Status preflight(const Policy& policy) const override {
        const auto full = compile(policy);
        if (!full.ok()) return full.status;
        Interfaces links;
        if (auto s = verify_plan(full.value, links, policy.create_tun); !s.ok()) return s;
        WfpData<FWP_BYTE_BLOB> app;
        if (auto s = application_id(policy.core_path, app); !s.ok()) return s;
        const auto validate = [&](const Plan& plan) -> Status {
            for (const auto& rule : plan.permits) {
                PackedFilter packed;
                if (auto s = packed.build(rule, sublayer_key(), app.value, links.index(rule)); !s.ok()) return s;
            }
            return {};
        };
        if (auto s = validate(full.value); !s.ok()) return s;
        if (auto s = validate(handshake_plan(full.value, policy.controller_port)); !s.ok()) return s;
        // Read-only transaction. Do not call present(), which claims a
        // retained base. Either empty or completely verified is valid here.
        return win::check_base().status;
    }

    Result<bool> present() override {
        if (desktop_ && !exclusive_.held()) {
            const auto empty = win::desktop_empty();
            if (!empty.ok()) return {empty.status};
            if (empty.value) return {{}, false};
        }
        auto state = win::check_base();
        if (state.ok() && state.value) {
            if (auto s = exclusive_.acquire(); !s.ok()) return {s};
        } else if (state.ok() && !dynamic_) exclusive_.release();
        return state;
    }

    Status ensure_base() override {
        if (auto s = exclusive_.acquire(); !s.ok()) return s;
        if (auto s = win::ensure_base(); !s.ok()) {
            if (desktop_ && !dynamic_) {
                const auto empty = win::desktop_empty();
                if (empty.ok() && empty.value) exclusive_.release();
            }
            return s;
        }
        if (dynamic_) return {Error::busy};
        if (auto s = open(); !s.ok()) return s;
        return close();
    }

    Status close() override {
        if (!dynamic_) return {};
        // BFE removes every permit owned by this session. The base is in a
        // separate persistent transaction and is not referenced by this close.
        auto rc = FwpmEngineClose0(dynamic_);
        if (rc != ERROR_SUCCESS) return error(Error::wfp_remove, rc);
        dynamic_ = nullptr;
        ids_.clear();
        active_ = {};
        app_.clear();
        return {};
    }

    Status install(const Plan& requested) override {
        if (auto s = exclusive_.acquire(); !s.ok()) return s;
        Interfaces links;
        if (auto s = verify_plan(requested, links); !s.ok()) return s;
        auto base = win::check_base();
        if (!base.ok() || !base.value) return base.ok() ? Status{Error::not_armed} : base.status;
        WfpData<FWP_BYTE_BLOB> app;
        if (auto s = application_id(requested.core_path, app); !s.ok()) return s;
        std::vector<UINT8> blob(app.value->data, app.value->data + app.value->size);
        std::vector<UINT64> ids(requested.permits.size());
        Plan plan = requested;
        if (auto s = open(); !s.ok()) return s;
        Transaction tx{dynamic_};
        if (auto s = tx.begin(); !s.ok()) return s;
        for (auto old : ids_) {
            const auto rc = FwpmFilterDeleteById0(dynamic_, old);
            if (rc != ERROR_SUCCESS) return error(Error::wfp_remove, rc);
        }
        for (std::size_t i = 0; i < plan.permits.size(); ++i) {
            PackedFilter packed;
            const auto& permit = plan.permits[i];
            if (auto s = packed.build(permit, sublayer_key(), app.value, links.index(permit)); !s.ok()) return s;
            const auto rc = FwpmFilterAdd0(dynamic_, &packed.filter(), nullptr, &ids[i]);
            if (rc != ERROR_SUCCESS) return error(Error::wfp_write, rc);
        }
        if (auto s = tx.commit(); !s.ok()) return s;
        active_ = std::move(plan);
        ids_ = std::move(ids);
        app_ = std::move(blob);
        return {};
    }

    Status audit() override {
        if (!dynamic_) return ids_.empty() ? Status{} : Status{Error::verify_failed};
        if (ids_.empty() || ids_.size() != active_.permits.size() || app_.empty())
            return {Error::verify_failed};
        Interfaces links;
        if (auto s = verify_plan(active_, links); !s.ok()) return s;
        FWP_BYTE_BLOB app{static_cast<UINT32>(app_.size()), app_.data()};
        for (std::size_t i = 0; i < ids_.size(); ++i) {
            PackedFilter packed;
            const auto& permit = active_.permits[i];
            if (auto s = packed.build(permit, sublayer_key(), &app, links.index(permit)); !s.ok()) return s;
            WfpData<FWPM_FILTER0> filter;
            auto rc = FwpmFilterGetById0(dynamic_, ids_[i], &filter.value);
            if (rc != ERROR_SUCCESS) return error(Error::wfp_read, rc);
            if (!filter.value || !packed.matches(*filter.value)) return {Error::verify_failed};
        }
        return {};
    }

    Status remove_base() override {
        if (dynamic_) return {Error::busy};
        if (desktop_ && !exclusive_.held()) {
            const auto empty = win::desktop_empty();
            if (!empty.ok()) return empty.status;
            if (empty.value) return {};
        }
        if (auto s = exclusive_.acquire(); !s.ok()) return s;
        auto result = win::remove_base();
        if (result.ok()) exclusive_.release();
        return result;
    }
};
} // namespace
} // namespace fc::strict::win

namespace fc::strict {
std::unique_ptr<Firewall> make_windows_firewall() {
    return std::make_unique<win::WindowsFirewall>();
}
std::unique_ptr<Firewall> make_windows_desktop_firewall() {
    return std::make_unique<win::WindowsFirewall>(true);
}
} // namespace fc::strict
