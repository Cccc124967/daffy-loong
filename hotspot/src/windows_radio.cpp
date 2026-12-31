#include "windows_detail.h"
#include <fc/hotspot.h>

#include <windows.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Foundation.Metadata.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Networking.NetworkOperators.h>

#include <chrono>
#include <utility>

namespace fc::hotspot::detail {
namespace {

namespace foundation = winrt::Windows::Foundation;
namespace connectivity = winrt::Windows::Networking::Connectivity;
namespace operators = winrt::Windows::Networking::NetworkOperators;
using foundation::AsyncStatus;
using connectivity::ConnectionProfile;
using connectivity::NetworkInformation;
using Manager = operators::NetworkOperatorTetheringManager;
using BandControl = operators::INetworkOperatorTetheringAccessPointConfiguration2;
using NativeBand = operators::TetheringWiFiBand;
using NativePower = operators::TetheringOperationalState;
using Toggle = foundation::IAsyncOperation<operators::NetworkOperatorTetheringOperationResult>;
using namespace std::chrono_literals;

Status native_failure(Error fallback, std::int32_t code) noexcept {
    if (code == E_ACCESSDENIED) fallback = Error::access_denied;
    if (code == E_NOTIMPL || code == E_NOINTERFACE || code == REGDB_E_CLASSNOTREG ||
        code == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)) fallback = Error::unsupported;
    if (code == HRESULT_FROM_WIN32(ERROR_CANCELLED)) fallback = Error::cancelled;
    return {fallback, code};
}

// WinRT error messages can contain configuration data. Keep only a numeric code.
Status failure(Error fallback) noexcept {
    try { throw; }
    catch (const winrt::hresult_error& e) { return native_failure(fallback, e.code().value); }
    catch (...) { return {Error::internal}; }
}

Capability capability(operators::TetheringCapability value) noexcept {
    using Native = operators::TetheringCapability;
    switch (value) {
    case Native::Enabled: return Capability::enabled;
    case Native::DisabledByGroupPolicy: return Capability::policy;
    case Native::DisabledByHardwareLimitation: return Capability::hardware;
    case Native::DisabledByOperator: return Capability::operator_limit;
    case Native::DisabledBySystemCapability: return Capability::permission;
    case Native::DisabledBySku:
    case Native::DisabledByRequiredAppNotInstalled: return Capability::other;
    default: return Capability::unknown;
    }
}

Band band_from(NativeBand value) noexcept {
    switch (value) {
    case NativeBand::Auto: return Band::automatic;
    case NativeBand::TwoPointFourGigahertz: return Band::ghz2_4;
    case NativeBand::FiveGigahertz: return Band::ghz5;
    case NativeBand::SixGigahertz: return Band::ghz6;
    default: return Band::unknown;
    }
}

// Read-only operations can be abandoned on timeout. Mutations use finish() below.
template<class T>
Status query(const foundation::IAsyncOperation<T>& operation, T& result) {
    if (!operation) return {Error::unavailable};
    switch (operation.wait_for(5s)) {
    case AsyncStatus::Completed:
        result = operation.GetResults();
        return {};
    case AsyncStatus::Canceled: return {Error::cancelled};
    case AsyncStatus::Error: return native_failure(Error::radio_failed, operation.ErrorCode().value);
    default:
        try { operation.Cancel(); } catch (...) {}
        return {Error::timeout};
    }
}

connectivity::NetworkAdapter find_adapter(const winrt::guid& id) {
    // A tunnel with an IP address may not be in the saved profile enumeration.
    for (const auto& host : NetworkInformation::GetHostNames()) {
        auto ip = host.IPInformation();
        if (!ip) continue;
        auto adapter = ip.NetworkAdapter();
        if (adapter && adapter.NetworkAdapterId() == id) return adapter;
    }
    for (const auto& profile : NetworkInformation::GetConnectionProfiles()) {
        auto adapter = profile.NetworkAdapter();
        if (adapter && adapter.NetworkAdapterId() == id) return adapter;
    }
    return nullptr;
}

Status select_profile(std::string_view uplink, ConnectionProfile& profile, RadioInfo& info) {
    if (uplink.empty()) {
        profile = NetworkInformation::GetInternetConnectionProfile();
        if (!profile) return {Error::no_profile};
        auto adapter = profile.NetworkAdapter();
        if (!adapter) return {Error::no_profile};
        info.uplink = adapter_id(winrt::to_string(winrt::to_hstring(adapter.NetworkAdapterId())));
        if (info.uplink.empty()) return {Error::no_profile};
    } else {
        if (adapter_id(uplink) != uplink) return {Error::invalid_input};
        const winrt::guid id{uplink};
        auto adapter = find_adapter(id);
        if (!adapter) return {Error::no_profile};
        // Saved profiles include disconnected networks. Always resolve the current one.
        auto status = query(adapter.GetConnectedProfileAsync(), profile);
        if (!status.ok()) return status;
        if (!profile) return {Error::no_profile};
        auto actual = profile.NetworkAdapter();
        if (!actual || actual.NetworkAdapterId() != id) return {Error::no_profile};
        info.uplink = uplink;
    }
    info.capability = capability(Manager::GetTetheringCapabilityFromConnectionProfile(profile));
    return {};
}

void read_clients(const Manager& manager, RadioInfo& info) {
    using winrt::Windows::Networking::HostNameType;
    auto list = manager.GetTetheringClients();
    if (!list) return;
    std::vector<Client> clients;
    for (const auto& entry : list) {
        Client client;
        client.mac = winrt::to_string(entry.MacAddress());
        auto names = entry.HostNames();
        if (!names) return;
        for (const auto& host : names) {
            const auto type = host.Type();
            if (type == HostNameType::Ipv4 || type == HostNameType::Ipv6)
                client.addresses.emplace_back(winrt::to_string(host.CanonicalName()));
        }
        clients.push_back(std::move(client));
    }
    info.clients = std::move(clients);
    info.clients_available = true;
}

void read_state(const Manager& manager, RadioInfo& info, bool stopping, bool include_clients) {
    switch (manager.TetheringOperationalState()) {
    case NativePower::On: info.power = Power::on; break;
    case NativePower::Off: info.power = Power::off; break;
    case NativePower::InTransition: info.power = stopping ? Power::stopping : Power::starting; break;
    default: info.power = Power::unknown; break;
    }
    // Ancillary metadata must not prevent cleanup if the upstream has gone away.
    try {
        info.band_selection = foundation::Metadata::ApiInformation::IsPropertyPresent(
            L"Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration", L"Band");
    } catch (const winrt::hresult_error&) {}
    try {
        info.max_clients = manager.MaxClientCount();
        info.client_count = manager.ClientCount();
        if (include_clients && info.power == Power::on) read_clients(manager, info);
    } catch (const winrt::hresult_error&) {}
}

Status probe_profile(std::string_view uplink, bool keep_session, Manager& manager,
                     RadioInfo& info) try {
    ConnectionProfile profile{nullptr};
    auto status = select_profile(uplink, profile, info);
    if (!status.ok() || keep_session || info.capability != Capability::enabled) return status;
    manager = Manager::CreateFromConnectionProfile(profile);
    if (!manager) return {Error::unavailable};
    read_state(manager, info, false, false);
    return {};
} catch (...) { return failure(Error::radio_failed); }

Status set_band(const BandControl& control, Band band) {
    if (!control) return band == Band::automatic ? Status{} : Status{Error::unsupported};
    NativeBand requested;
    switch (band) {
    case Band::automatic: requested = NativeBand::Auto; break;
    case Band::ghz2_4: requested = NativeBand::TwoPointFourGigahertz; break;
    case Band::ghz5: requested = NativeBand::FiveGigahertz; break;
    case Band::ghz6: requested = NativeBand::SixGigahertz; break;
    default: return {Error::unsupported};
    }
    if (control.Band() == requested) return {};
    if (requested != NativeBand::Auto) {
        bool supported = false;
        auto status = query(control.IsBandSupportedAsync(requested), supported);
        if (!status.ok()) return status;
        if (!supported) return {Error::unsupported};
    }
    control.Band(requested);
    return {};
}

class WindowsRadio final : public Radio {
    Manager manager_{nullptr};
    std::string selected_;
    bool ready_ = false;       // A live, explicitly selected upstream passed inspection.
    bool touched_ = false;     // Keep the manager for rollback even without a live profile.
    bool owned_ = false;       // Only an actual successful start grants permission to stop.
    bool observed_on_ = false;
    bool stopping_ = false;
    foundation::IAsyncAction applying_{nullptr};
    Toggle toggling_{nullptr};

    bool matches(std::string_view id) const noexcept {
        return manager_ && !id.empty() && selected_ == id;
    }

    // wait_for installs a completion handler once. On subsequent calls only poll
    // Status. A timeout does not cancel a mutation or imply it had no effect.
    Status finish(bool wait) noexcept {
        using Outcome = operators::TetheringOperationStatus;
        if (!applying_ && !toggling_) return {};
        AsyncStatus state;
        try {
            if (applying_) state = wait ? applying_.wait_for(30s) : applying_.Status();
            else state = wait ? toggling_.wait_for(30s) : toggling_.Status();
        } catch (...) {
            return {Error::timeout, failure(Error::timeout).native_code};
        }
        if (state != AsyncStatus::Completed && state != AsyncStatus::Canceled &&
            state != AsyncStatus::Error) return {Error::timeout};
        auto action = std::exchange(applying_, nullptr);
        auto toggle = std::exchange(toggling_, nullptr);
        const auto error = action ? Error::configure_failed :
            (stopping_ ? Error::stop_failed : Error::start_failed);
        try {
            if (state == AsyncStatus::Canceled) return {Error::cancelled};
            if (state == AsyncStatus::Error)
                return native_failure(error, action ? action.ErrorCode().value : toggle.ErrorCode().value);
            if (action) {
                action.GetResults();
                return {};
            }
            auto result = toggle.GetResults();
            if (!result) return {error};
            const auto status = result.Status();
            if (status == Outcome::Success) {
                owned_ = !stopping_;
                return {};
            }
            const auto code = static_cast<std::int32_t>(status);
            if (status == Outcome::AlreadyOn || status == Outcome::OperationInProgress)
                return {Error::hotspot_busy, code};
            return {error, code};
        } catch (...) { return failure(error); }
    }

    Status barrier() noexcept {
        // After a timeout the controller reconciles AP data and power directly.
        // A late failed start never grants ownership, including AlreadyOn.
        auto status = finish(false);
        return (applying_ || toggling_) ? status : Status{};
    }

public:
    ~WindowsRadio() override {
        // Only abandon a pending write when the controller can no longer retry.
        // Never cancel a pending stop. Cancellation is not proof of rollback.
        try {
            if (applying_ && applying_.Status() == AsyncStatus::Started) applying_.Cancel();
            if (toggling_ && !stopping_ && toggling_.Status() == AsyncStatus::Started)
                toggling_.Cancel();
        } catch (...) {}
    }

    Result<RadioInfo> inspect(std::string_view uplink) override try {
        if (auto s = barrier(); !s.ok()) return {s};
        const bool use_default = uplink.empty();
        const bool cached = matches(uplink) && touched_;
        if (!use_default && owned_ && !cached) return {{Error::busy}};
        if (!use_default) ready_ = false;

        RadioInfo info;
        Manager candidate{nullptr};
        auto status = probe_profile(uplink, cached && owned_, candidate, info);
        if (!status.ok() && !cached) return {status};
        if (status.ok() && candidate && !use_default) {
            if (!cached) {
                touched_ = false;
                stopping_ = false;
            }
            selected_ = uplink;
            manager_ = std::move(candidate);
            ready_ = true;
        } else if (cached) {
            // A lost profile must block startup without preventing cleanup.
            if (!status.ok()) info.capability = Capability::unknown;
            info.uplink = selected_;
            read_state(manager_, info, stopping_, owned_);
            if (owned_ && info.power == Power::on) observed_on_ = true;
            if (owned_ && observed_on_ && info.power == Power::off) {
                // A later On could be another user's session.
                owned_ = false;
                return {{Error::ownership_lost}};
            }
        }
        return {{}, std::move(info)};
    } catch (...) { return {failure(Error::radio_failed)}; }

    Result<AccessPoint> read_ap(std::string_view uplink) override try {
        if (auto s = barrier(); !s.ok()) return {s};
        if (!matches(uplink) || (!ready_ && !touched_)) return {{Error::no_profile}};
        auto config = manager_.GetCurrentAccessPointConfiguration();
        if (!config) return {{Error::radio_failed}};
        auto control = config.try_as<BandControl>();
        AccessPoint ap{winrt::to_string(config.Ssid()), winrt::to_string(config.Passphrase()),
                       control ? band_from(control.Band()) : Band::automatic};
        return {{}, std::move(ap)};
    } catch (...) { return {failure(Error::radio_failed)}; }

    Status configure(std::string_view uplink, const AccessPoint& ap) override try {
        if (auto s = barrier(); !s.ok()) return s;
        if (!matches(uplink) || (!ready_ && !touched_)) return {Error::no_profile};
        if (owned_ || manager_.TetheringOperationalState() != NativePower::Off)
            return {Error::hotspot_busy};
        // Edit a copy of the current settings to preserve the OS authentication mode.
        auto config = manager_.GetCurrentAccessPointConfiguration();
        if (!config) return {Error::configure_failed};
        if (auto s = set_band(config.try_as<BandControl>(), ap.band); !s.ok()) return s;
        config.Ssid(winrt::to_hstring(ap.ssid));
        config.Passphrase(winrt::to_hstring(ap.passphrase));
        if (manager_.TetheringOperationalState() != NativePower::Off) return {Error::hotspot_busy};
        touched_ = true;
        applying_ = manager_.ConfigureAccessPointAsync(config);
        if (!applying_) return {Error::configure_failed};
        return finish(true);
    } catch (...) { return failure(Error::configure_failed); }

    Status start(std::string_view uplink) override try {
        if (auto s = barrier(); !s.ok()) return s;
        if (!matches(uplink) || !ready_) return {Error::no_profile};
        if (owned_ || manager_.TetheringOperationalState() != NativePower::Off)
            return {Error::hotspot_busy};
        stopping_ = false;
        observed_on_ = false;
        toggling_ = manager_.StartTetheringAsync();
        if (!toggling_) return {Error::start_failed};
        touched_ = true;
        ready_ = false;
        return finish(true);
    } catch (...) { return failure(Error::start_failed); }

    Status stop(std::string_view uplink) override try {
        if (auto s = barrier(); !s.ok()) return s;
        if (!matches(uplink)) return {Error::ownership_lost};
        if (!owned_ && stopping_) return {}; // Late successful stop. Controller verifies Off.
        const auto state = manager_.TetheringOperationalState();
        if (state == NativePower::Off) {
            // A late failed start needs no stop, but its AP settings may need restoring.
            owned_ = false;
            stopping_ = true;
            return {};
        }
        if (!owned_) return {Error::ownership_lost};
        if (state == NativePower::InTransition) return {Error::timeout};
        if (state != NativePower::On) return {Error::busy};
        stopping_ = true;
        toggling_ = manager_.StopTetheringAsync();
        if (!toggling_) return {Error::stop_failed};
        return finish(true);
    } catch (...) { return failure(Error::stop_failed); }
};

} // namespace

std::unique_ptr<Radio> make_windows_radio() {
    return std::make_unique<WindowsRadio>();
}

} // namespace fc::hotspot::detail
