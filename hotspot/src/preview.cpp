#include <fc/hotspot_preview.h>

#include <algorithm>
#include <utility>

namespace fc::hotspot::preview {
namespace {
constexpr auto wireless = "10000000-0000-4000-8000-000000000002";
constexpr auto wired = "10000000-0000-4000-8000-000000000003";

class Preview final : public Platform, public Sharing, public Radio {
    std::shared_ptr<Controls> controls_;
    AccessPoint ap_{"FC Preview", "offline-example", Band::automatic};
    bool on_ = false;
public:
    explicit Preview(std::shared_ptr<Controls> controls) : controls_(std::move(controls)) {}
    Sharing& sharing() override { return *this; }
    Radio& radio() override { return *this; }

    Result<Network> snapshot() override {
        Network n;
        n.adapters = {
            {wired, "Ethernet (demo)", 1, 6, true, true, false, false, {"192.0.2.12"}, 1001, {24}},
            {tunnel, "TUN (demo)", 2, 53, controls_->tunnel_ready.load(), false, true, false,
             {"198.18.0.1"}, 1002, {30}},
            {wireless, "Wi-Fi Direct (demo)", 3, 71, on_, false, false, true, {"192.168.42.1"}, 1003, {24}}
        };
        if (controls_->sharing_busy) n.shared_public = {wired};
        else if (on_) {
            n.shared_public = {tunnel};
            n.shared_private = {wireless};
        }
        return {{}, std::move(n)};
    }

    Result<RadioInfo> inspect(std::string_view id) override {
        if (!id.empty() && id != tunnel && id != wired) return {{Error::no_profile}};
        RadioInfo r;
        r.uplink = id.empty() ? wired : id;
        r.capability = controls_->capability.load();
        r.power = on_ ? Power::on : Power::off;
        r.max_clients = 8;
        r.band_selection = true;
        if (on_) {
            r.clients_available = true;
            r.client_count = std::min(controls_->clients.load(), r.max_clients);
            for (unsigned i = 0; i < r.client_count; ++i)
                r.clients.push_back({"02:00:00:00:00:0" + std::to_string(i + 1),
                                     {"192.168.42." + std::to_string(i + 10)}});
        }
        return {{}, std::move(r)};
    }

    Result<AccessPoint> read_ap(std::string_view) override { return {{}, ap_}; }
    Status configure(std::string_view, const AccessPoint& ap) override {
        if (on_) return {Error::hotspot_busy};
        ap_ = ap;
        return {};
    }
    Status start(std::string_view id) override {
        if (id != tunnel || !controls_->tunnel_ready) return {Error::tun_missing};
        if (on_) return {Error::hotspot_busy};
        on_ = true;
        return {};
    }
    Status stop(std::string_view) override { on_ = false; return {}; }
};
} // namespace

std::unique_ptr<Service> make_service(std::shared_ptr<Controls> controls,
                                      std::shared_ptr<ForwardGuard> forward,
                                      TunGuard guard) {
    if (!controls) controls = std::make_shared<Controls>();
    return std::make_unique<Service>(
        [controls] { return std::make_unique<Preview>(controls); },
        [controls, guard = std::move(guard)](std::string_view id) {
            return id == tunnel && controls->tunnel_ready && (!guard || guard(id));
        },
        std::move(forward));
}

} // namespace fc::hotspot::preview
