#include <fc/hotspot.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <thread>
#include <utility>

namespace fc::hotspot {
namespace {

using View = std::string_view;
constexpr unsigned settle_steps = 32;

// Reject malformed Unicode and controls, including the Unicode line separators.
// Windows may further restrict the character set on a particular locale.
bool valid_ssid(View value) {
    if (value.empty() || value.size() > 32 || value.front() == ' ' || value.back() == ' ') return false;
    while (!value.empty()) {
        auto first = static_cast<unsigned char>(value.front());
        value.remove_prefix(1);
        if (first < 0x20 || first == 0x7f) return false;
        if (first < 0x80) continue;
        if (first < 0xc2 || first > 0xf4) return false;
        unsigned count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (value.size() < count) return false;
        const auto second = static_cast<unsigned char>(value[0]);
        if ((first == 0xc2 && second < 0xa0) || (first == 0xe0 && second < 0xa0) ||
            (first == 0xed && second > 0x9f) || (first == 0xf0 && second < 0x90) ||
            (first == 0xf4 && second > 0x8f) || (first == 0xe2 && second == 0x80 &&
            (value[1] == '\xa8' || value[1] == '\xa9'))) return false;
        for (unsigned i = 0; i < count; ++i)
            if ((value[i] & 0xc0) != 0x80) return false;
        value.remove_prefix(count);
    }
    return true;
}

bool valid_key(View key) {
    return key.size() >= 8 && key.size() <= 63 && key.front() != ' ' && key.back() != ' ' &&
           std::ranges::all_of(key, [](unsigned char c) { return c >= 0x20 && c <= 0x7e; });
}

bool parse_address(View address, std::array<unsigned, 4>& octet) {
    for (unsigned i = 0; i < 4; ++i) {
        const auto pos = address.find('.');
        if ((i == 3) != (pos == View::npos)) return false;
        const auto part = address.substr(0, pos);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0')) return false;
        auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), octet[i]);
        if (ec != std::errc() || ptr != part.data() + part.size() || octet[i] > 255) return false;
        if (i < 3) address.remove_prefix(pos + 1);
    }
    return true;
}

bool usable_address(View address) {
    std::array<unsigned, 4> octet{};
    return parse_address(address, octet) && octet[0] > 0 && octet[0] != 127 &&
           octet[0] < 224 && !(octet[0] == 169 && octet[1] == 254);
}

bool private_gateway(View address, std::uint8_t prefix) {
    std::array<unsigned, 4> ip{};
    if (prefix < 8 || prefix > 30 || !parse_address(address, ip)) return false;
    // The entire subnet, not just the gateway, must be inside RFC 1918.
    if (!(ip[0] == 10 ||
          (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 && prefix >= 12) ||
          (ip[0] == 192 && ip[1] == 168 && prefix >= 16))) return false;
    const auto host_mask = (std::uint32_t{1} << (32 - prefix)) - 1;
    const auto host = ((ip[0] << 24) | (ip[1] << 16) | (ip[2] << 8) | ip[3]) & host_mask;
    return host != 0 && host != host_mask;
}

bool unique_link(const Network& net, const Adapter& card) {
    return card.luid && card.index && std::ranges::none_of(net.adapters, [&](const auto& other) {
        return &other != &card && (other.index == card.index || other.luid == card.luid);
    });
}

// Treat duplicate identities as ambiguous even if the first entry looks valid.
const Adapter* lookup(const Network& net, View id) {
    const Adapter* match = nullptr;
    for (const auto& card : net.adapters) {
        if (card.id != id) continue;
        if (match) return nullptr;
        match = &card;
    }
    return match;
}

bool valid_tunnel(const Adapter* card) {
    return card && card->up && card->tunnel && !card->physical && !card->wifi && card->index;
}

bool available(const Network& net) {
    return net.shared_public.empty() && net.shared_private.empty();
}

void forget(std::optional<AccessPoint>& ap) {
    if (!ap) return;
    // Best effort only. Caller and OS copies are outside this object's control.
    volatile char* bytes = ap->passphrase.data();
    for (std::size_t i = 0; i < ap->passphrase.size(); ++i) bytes[i] = 0;
    ap.reset();
}

} // namespace

std::string adapter_id(View input) {
#ifdef __APPLE__
    if (input.starts_with("utun") && input.size() > 4 && input.size() <= 9 &&
        input.substr(4).find_first_not_of("0123456789") == View::npos) return std::string(input);
#endif
    if (input.size() == 38 && input.front() == '{' && input.back() == '}')
        input = input.substr(1, 36);
    if (input.size() != 36) return {};
    std::string result(input);
    bool nonzero = false;
    for (unsigned i = 0; i < result.size(); ++i) {
        auto& c = result[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return {};
            continue;
        }
        if (c >= 'A' && c <= 'F') c += 'a' - 'A';
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return {};
        nonzero |= c != '0';
    }
    return nonzero ? result : std::string{};
}

Status validate(const Request& request) {
    if (adapter_id(request.tun_id).empty()) return {Error::invalid_input};
    if (!request.access_point) return {};
    const auto& ap = *request.access_point;
    if (!valid_ssid(ap.ssid) || !valid_key(ap.passphrase)) return {Error::invalid_input};
    switch (ap.band) {
    case Band::automatic: case Band::ghz2_4: case Band::ghz5: case Band::ghz6: return {};
    default: return {Error::invalid_input};
    }
}

Session::Session(Radio& radio, Sharing& sharing, TunGuard guard, Pause pause,
                 std::shared_ptr<ForwardGuard> forward)
    : radio_(radio), sharing_(sharing), guard_(std::move(guard)), pause_(std::move(pause)),
      forward_(std::move(forward)) {
    if (!pause_) pause_ = [] { std::this_thread::sleep_for(std::chrono::milliseconds(250)); };
}

Session::~Session() {
    try {
        if (report_.phase != Phase::idle) stop();
    } catch (...) {}
    forget(original_);
    forget(applied_);
}

Discovery Session::discover(View uplink) {
    Discovery d;
    const auto id = adapter_id(uplink);
    if (report_.phase != Phase::idle || (!uplink.empty() && id.empty())) {
        d.network.status = d.radio.status = {report_.phase == Phase::idle ? Error::invalid_input : Error::busy};
        return d;
    }
    try { d.network = sharing_.snapshot(); }
    catch (...) { d.network.status = {Error::adapter_query}; }
    try { d.radio = radio_.inspect(id); }
    catch (...) { d.radio.status = {Error::radio_failed}; }
    // Discovery never exposes clients belonging to pre-existing hotspots.
    d.radio.value.clients.clear();
    d.radio.value.clients_available = false;
    return d;
}

Status Session::preflight(bool first) {
    const auto& id = report_.tun_id;
    if (!guard_ || !guard_(id)) return {Error::tun_untrusted};
    auto net = sharing_.snapshot();
    if (!net.ok()) return net.status;
    if (!available(net.value)) return {Error::sharing_busy};
    const auto* card = lookup(net.value, id);
    if (!valid_tunnel(card)) return {Error::tun_missing};
    if (forward_ && !unique_link(net.value, *card)) return {Error::tun_untrusted};
    if (!first && (card->index != path_.tun_index || (forward_ && card->luid != path_.tun_luid)))
        return {Error::lost_uplink};
    path_.tun_index = card->index;
    path_.tun_luid = card->luid;
    auto radio = radio_.inspect(id);
    if (!radio.ok()) return radio.status;
    if (radio.value.uplink != id) return {Error::tun_untrusted};
    switch (radio.value.capability) {
    case Capability::enabled: break;
    case Capability::permission: case Capability::policy: return {Error::access_denied};
    case Capability::hardware: return {Error::unsupported};
    default: return {Error::unavailable};
    }
    return radio.value.power == Power::off ? Status{} : Status{Error::hotspot_busy};
}

// WinRT completing StartTetheringAsync isn't evidence of the forwarding path.
// Wait only for missing interfaces, never for an explicitly different public side.
Status Session::verify(bool settling) {
    const auto& id = report_.tun_id;
    if (!guard_(id)) return {Error::lost_uplink};
    auto net = sharing_.snapshot();
    if (!net.ok()) return net.status;
    const auto& n = net.value;
    const auto* tun = lookup(n, id);
    if (!valid_tunnel(tun) || tun->index != path_.tun_index ||
        (forward_ && (tun->luid != path_.tun_luid || !unique_link(n, *tun))))
        return {Error::lost_uplink};
    if (n.shared_public.size() > 1 || n.shared_private.size() > 1 ||
        (!n.shared_public.empty() && n.shared_public.front() != id)) return {Error::topology_mismatch};

    const Status pending{settling ? Error::unstable : Error::topology_mismatch};
    if (n.shared_public.empty() || n.shared_private.empty()) return pending;
    const auto& down = n.shared_private.front();
    if (adapter_id(down) != down || down.empty() || down == id ||
        (!report_.private_id.empty() && report_.private_id != down)) return {Error::topology_mismatch};
    const auto* ap = lookup(n, down);
    if (!ap) return pending;
    if (ap->physical || ap->tunnel || !ap->wifi || ap->index == path_.tun_index)
        return {Error::topology_mismatch};
    if (!ap->up || !ap->index) return pending;
    const auto ipv4 = std::ranges::find_if(ap->ipv4, usable_address);
    if (ipv4 == ap->ipv4.end()) return pending;
    if (forward_) {
        if (!unique_link(n, *ap) || ap->ipv4.size() != ap->ipv4_prefix.size() ||
            std::ranges::count_if(ap->ipv4, usable_address) != 1) return {Error::topology_mismatch};
        const auto prefix = ap->ipv4_prefix[static_cast<std::size_t>(ipv4 - ap->ipv4.begin())];
        if (!private_gateway(*ipv4, prefix)) return {Error::topology_mismatch};
        ForwardPath candidate{tun->luid, ap->luid, tun->index, ap->index, *ipv4, prefix};
        if (path_.private_luid && path_ != candidate) return {Error::topology_mismatch};
        path_ = std::move(candidate);
    }
    auto state = radio_.inspect(id);
    if (!state.ok()) return state.status;
    const auto& r = state.value;
    if (r.uplink != id || (!settling && r.power == Power::off)) return {Error::ownership_lost};
    if (r.capability != Capability::enabled) return {Error::lost_uplink};
    if (r.power != Power::on) return pending;
    if (!guard_(id)) return {Error::lost_uplink};
    report_.private_id = down;
    report_.gateway = *ipv4;
    report_.client_count = r.client_count;
    report_.max_clients = r.max_clients;
    report_.clients_available = r.clients_available;
    report_.clients = r.clients_available ? std::move(state.value.clients) : std::vector<Client>{};
    return {};
}

Status Session::permit(const Cancelled& cancelled) {
    if (cancelled && cancelled()) return {Error::cancelled};
    if (!forward_) return {};
    if (!reserved_ || revoked_ || !forward_->allow(path_)) return {Error::forwarding_denied};
    if (cancelled && cancelled()) return {Error::cancelled};
    return {};
}

Report Session::start(const Request& request, Cancelled cancelled) {
    if (report_.phase != Phase::idle) {
        auto rejected = report_;
        rejected.status = {Error::busy};
        return rejected;
    }
    report_ = {};
    report_.phase = Phase::starting;
    try {
        const auto abort = [&] { return cancelled && cancelled(); };
        if (auto s = validate(request); !s.ok()) return end(s);
        report_.tun_id = adapter_id(request.tun_id);
        const auto& id = report_.tun_id;
        if (abort()) return end({Error::cancelled});
        if (auto s = preflight(true); !s.ok()) return end(s);
        if (forward_) {
            if (abort()) return end({Error::cancelled});
            if (!forward_->reserve(path_.tun_luid)) return end({Error::forwarding_denied});
            reserved_ = true;
            if (abort()) return end({Error::cancelled});
        }
        if (request.access_point) {
            auto old = radio_.read_ap(id);
            if (!old.ok()) return end(old.status);
            if (old.value != *request.access_point) {
                if (old.value.ssid.empty() || old.value.band == Band::unknown || !valid_key(old.value.passphrase))
                    return end({Error::configure_failed}); // No reliable way to undo this change.
                if (abort()) return end({Error::cancelled});
                original_ = std::move(old.value);
                applied_ = request.access_point;
                dirty_ = true; // A failed call might have already persisted the setting.
                if (auto s = radio_.configure(id, *applied_); !s.ok()) return end(s);
            }
        }
        // The dialog or the OS may have changed ownership while configuring.
        if (auto s = preflight(false); !s.ok()) return end(s);
        if (request.access_point) {
            auto actual = radio_.read_ap(id);
            if (!actual.ok()) return end(actual.status);
            if (actual.value != *request.access_point) return end({Error::configure_failed});
        }
        if (abort()) return end({Error::cancelled});
        if (!guard_(id)) return end({Error::lost_uplink});
        // A start can take effect before throwing. As with a timeout, let the
        // radio settle that operation without touching anyone else's hotspot.
        report_.stopped_confirmed = false;
        owns_ = started_ = true;
        const auto start_result = radio_.start(id);
        owns_ = start_result.ok() || start_result.error == Error::timeout;
        started_ = owns_;
        if (!start_result.ok()) return end(start_result);
        for (unsigned i = 0; ; ++i) {
            if (abort()) return end({Error::cancelled});
            auto result = verify(true);
            if (result.ok()) break;
            if (result.error != Error::unstable) return end(result);
            if (i == settle_steps) return end({Error::timeout});
            pause_();
        }
        if (auto s = permit(cancelled); !s.ok()) return end(s);
        report_.phase = Phase::sharing;
        return report_;
    } catch (...) { return end({Error::internal}); }
}

Report Session::poll(Cancelled cancelled) {
    if (report_.phase != Phase::sharing) return report_;
    try {
        if (auto s = verify(false); !s.ok()) return end(s);
        if (forward_) {
            if (auto s = permit(cancelled); !s.ok()) return end(s);
        }
        return report_;
    } catch (...) { return end({Error::internal}); }
}

Report Session::stop() {
    if (report_.phase == Phase::idle) return report_;
    return end(report_.phase == Phase::cleanup_required ? report_.status : Status{});
}

Status Session::confirm_idle(bool check_sharing) {
    const auto& id = report_.tun_id;
    for (unsigned i = 0; ; ++i) {
        const auto state = radio_.inspect(id);
        if (!state.ok()) return state.status;
        if (state.value.uplink != id) return {Error::ownership_lost};
        if (state.value.power != Power::off) {
            if (!started_) return {Error::hotspot_busy};
            if (i == settle_steps) return {Error::timeout};
        } else {
            if (!check_sharing) return {};
            // A successful stop does not prove that WinRT has torn down ICS.
            // Never disable sharing globally or infer absence from a partial view.
            const auto net = sharing_.snapshot();
            if (!net.ok()) return net.status;
            if (available(net.value)) return {};
            if (!started_ || i == settle_steps) return {Error::sharing_busy};
        }
        pause_();
    }
}

Status Session::cleanup() {
    const auto& id = report_.tun_id;
    if (owns_) {
        // An exception may occur after stopping. A later retry must not stop
        // a newly started foreign AP in that case.
        owns_ = false;
        const auto stopped = radio_.stop(id);
        if (!stopped.ok()) {
            if (stopped.error == Error::ownership_lost) started_ = false;
            else owns_ = true;
            return stopped;
        }
    }
    if (dirty_) {
        if (auto off = confirm_idle(false); !off.ok()) return off;
        // Don't overwrite a change made from Windows Settings while sharing.
        auto now = radio_.read_ap(id);
        if (!now.ok()) return now.status;
        if (now.value != *original_) {
            if (now.value != *applied_) {
                restore_conflict_ = true;
            } else {
                if (auto s = radio_.configure(id, *original_); !s.ok()) return s;
                auto restored = radio_.read_ap(id);
                if (!restored.ok()) return restored.status;
                restore_conflict_ = restored.value != *original_;
            }
        }
        dirty_ = false;
        forget(original_);
        forget(applied_);
    }
    if (reserved_ || !report_.stopped_confirmed) {
        if (auto safe = confirm_idle(true); !safe.ok()) return safe;
        if (reserved_) {
            forward_->release();
            reserved_ = false;
        }
        report_.stopped_confirmed = true;
    }
    return restore_conflict_ ? Status{Error::restore_conflict} : Status{};
}

void Session::reset(Status cause, Status cleanup_status) {
    forget(original_);
    forget(applied_);
    path_ = {};
    revoked_ = false;
    owns_ = dirty_ = started_ = restore_conflict_ = false;
    report_ = {};
    report_.status = cause;
    report_.cleanup = cleanup_status;
}

Report Session::end(Status cause) {
    report_.phase = Phase::stopping;
    if (cause.error == Error::ownership_lost) owns_ = started_ = false;
    if (reserved_ && !revoked_) {
        forward_->revoke();
        revoked_ = true;
    }
    Status undo;
    try { undo = cleanup(); }
    catch (...) { undo = {Error::internal}; }
    if (!reserved_ && report_.stopped_confirmed &&
        (undo.ok() || undo.error == Error::restore_conflict || undo.error == Error::ownership_lost)) {
        reset(cause, undo);
    } else {
        report_.phase = Phase::cleanup_required;
        report_.status = cause;
        report_.cleanup = undo;
        report_.clients.clear();
        report_.client_count = 0;
        report_.clients_available = false;
    }
    return report_;
}

} // namespace fc::hotspot
