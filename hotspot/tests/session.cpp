#include <fc/hotspot.h>

#include <array>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {
using namespace fc::hotspot;

int checks = 0;
struct Failure { int line; };
// Print only a line number. Arguments can include AP credentials.
#define CHECK(expr) do { ++checks; if (!(expr)) throw Failure{__LINE__}; } while (false)

constexpr char tun[] = "aca71113-ec43-433b-8579-cd060454e1a4";
constexpr char wifi[] = "6fd4e843-14b3-4204-ab6d-e507ec1d72d3";
constexpr char wan[] = "cfc9a9f4-3333-4999-9012-00fbe17cbcfe";
constexpr char secret[] = "demo-passphrase-never-log";
const AccessPoint initial{"old-ap", "previous-key", Band::automatic};
const AccessPoint custom{"山顶热点", secret, Band::ghz5};
const Request use_existing{tun, std::nullopt};
const Request replace_ap{tun, custom};

struct FakeSharing final : Sharing {
    Network net{
        {
            {tun, "virtual TUN", 41, 131, true, false, true, false, {"198.18.0.1"}, 101, {30}},
            {wifi, "virtual Wi-Fi", 42, 71, true, false, false, true, {"192.168.52.1"}, 102, {24}},
            {wan, "physical WAN", 43, 6, true, true, false, false, {"192.0.2.1"}, 103, {24}}
        }, {}, {}
    };
    Status error;
    bool throws = false;
    unsigned lag = 0;

    Result<Network> snapshot() override {
        if (throws) throw std::runtime_error(secret);
        if (!error.ok()) return {error, {}};
        auto result = net;
        if (lag && !result.shared_public.empty()) {
            --lag;
            result.shared_public.clear();
            result.shared_private.clear();
        }
        return {{}, std::move(result)};
    }
};

struct FakeRadio final : Radio {
    FakeSharing& sharing;
    RadioInfo info{tun, Capability::enabled, Power::off, 8, 0, {}, true, true};
    AccessPoint ap = initial;
    Status inspect_error, read_error, configure_error, start_error, stop_error;
    std::function<void()> after_change, before_start_result, after_start, after_stop;
    std::function<void(char)> trace;
    bool ignore_change = false, throws = false;
    bool wrong_uplink = false, default_inspected = false;
    bool configured = false, attempted = false, stopped = false;
    bool stopped_foreign = false;
    bool our_session = false;
    bool pending_start = false;
    unsigned pending_stops = 0;
    unsigned stop_calls = 0;

    explicit FakeRadio(FakeSharing& fake) : sharing(fake) {}

    void record(std::string_view id) { if (id != tun) wrong_uplink = true; }

    Result<RadioInfo> inspect(std::string_view id) override {
        if (throws) throw std::runtime_error(secret);
        if (!inspect_error.ok()) return {inspect_error, {}};
        auto result = info;
        if (id.empty()) {
            result.uplink = wan;
            default_inspected = true;
        } else record(id);
        return {{}, std::move(result)};
    }

    Result<AccessPoint> read_ap(std::string_view id) override {
        record(id);
        return {read_error, ap};
    }

    Status configure(std::string_view id, const AccessPoint& value) override {
        if (trace) trace(value == custom ? 'C' : 'U');
        record(id);
        configured = true;
        if (!configure_error.ok()) return configure_error;
        if (!ignore_change) ap = value;
        if (value == custom && after_change) after_change();
        return {};
    }

    Status start(std::string_view id) override {
        if (trace) trace('S');
        record(id);
        attempted = true;
        if (before_start_result) before_start_result();
        if (!start_error.ok()) return start_error;
        our_session = true;
        info.power = Power::on;
        sharing.net.shared_public = {tun};
        sharing.net.shared_private = {wifi};
        if (after_start) after_start();
        return {};
    }

    Status stop(std::string_view id) override {
        ++stop_calls;
        if (trace) trace('X');
        record(id);
        if (pending_start) return {Error::timeout};
        if (pending_stops) { --pending_stops; return {Error::timeout}; }
        stopped = true;
        if (!our_session) stopped_foreign = true;
        if (!stop_error.ok()) return stop_error;
        our_session = false;
        info.power = Power::off;
        sharing.net.shared_public.clear();
        sharing.net.shared_private.clear();
        if (after_stop) after_stop();
        return {};
    }
};

// R reserve, C configure, S start, A allow/renew, V revoke, X stop,
// U undo settings, L release. The trace never records arguments.
struct FakeForward final : ForwardGuard {
    FakeRadio& radio;
    std::array<char, 64> events{};
    std::size_t used = 0;
    bool deny_reserve = false, deny_allow = false;
    bool throw_reserve = false, throw_allow = false;
    bool held = false, permitted = false, unsafe = false;
    ForwardPath last;

    explicit FakeForward(FakeRadio& r) : radio(r) {}
    void record(char action) noexcept {
        if (used < events.size()) events[used++] = action;
        else unsafe = true;
    }
    std::string_view log() const { return {events.data(), used}; }
    bool reserve(std::uint64_t luid) override {
        record('R');
        if (held || luid != 101 || radio.our_session) unsafe = true;
        if (throw_reserve) throw std::runtime_error(secret);
        held = !deny_reserve;
        return held;
    }
    bool allow(const ForwardPath& path) override {
        record('A');
        if (!held || !radio.our_session || radio.info.power != Power::on ||
            radio.sharing.net.shared_public != std::vector<std::string>{tun} ||
            radio.sharing.net.shared_private != std::vector<std::string>{wifi}) unsafe = true;
        last = path;
        permitted = true; // An exception may follow a partial write.
        if (throw_allow) throw std::runtime_error(secret);
        return !deny_allow;
    }
    void revoke() noexcept override {
        record('V');
        if (!held) unsafe = true;
        permitted = false;
    }
    void release() noexcept override {
        record('L');
        if (!held || permitted || radio.info.power != Power::off ||
            !radio.sharing.net.shared_public.empty() || !radio.sharing.net.shared_private.empty())
            unsafe = true;
        held = false;
    }
};

struct ProtectedFixture {
    FakeSharing sharing;
    FakeRadio radio{sharing};
    std::shared_ptr<FakeForward> guard = std::make_shared<FakeForward>(radio);
    Session session{radio, sharing, [](std::string_view id) { return id == tun; }, [] {}, guard};

    ProtectedFixture() { radio.trace = [this](char action) { guard->record(action); }; }
    void trace(std::string_view expected) {
        CHECK(!guard->unsafe && guard->log() == expected);
    }
};

struct Fixture {
    FakeSharing sharing;
    FakeRadio radio{sharing};
    bool trusted = true;
    Session session{radio, sharing, [this](std::string_view id) {
        return trusted && id == tun;
    }, [] {}};

    void untouched() const {
        CHECK(!radio.attempted && !radio.stopped && !radio.configured);
        CHECK(!radio.wrong_uplink);
        CHECK(radio.ap == initial);
    }
};

void rejected(const Report& result) {
    CHECK(!result.status.ok());
    CHECK(result.phase != Phase::sharing);
    for (std::string_view text : {std::string_view(result.tun_id), std::string_view(result.private_id),
                                 std::string_view(result.gateway), std::string_view(describe(result.status.error)),
                                 std::string_view(describe(result.cleanup.error))})
        CHECK(text.find(secret) == text.npos);
}

void inputs() {
    CHECK(adapter_id(tun) == tun);
    CHECK(adapter_id("{ACA71113-EC43-433B-8579-CD060454E1A4}") == tun);
    for (auto bad : {"", "virtual TUN", "00000000-0000-0000-0000-000000000000",
                     "aca71113-ec43-433b-8579-cd060454e1a4z", "aca71113-ec43-433b-8579-cd060454e1aG"}) {
        CHECK(adapter_id(bad).empty());
        Fixture f;
        rejected(f.session.start({bad, custom}));
        f.untouched();
    }
    CHECK(validate(use_existing).ok());
    CHECK(validate(replace_ap).ok());
    Request r = replace_ap;
    r.access_point->ssid = std::string(29, 'x') + "山";
    CHECK(validate(r).ok());
    r.access_point->ssid += 'x';
    CHECK(!validate(r).ok());
    for (auto bad : {"", " leading", "trailing ", "\x80", "\xc0\x80", "\xe4\xb8", "\xed\xa0\x80"}) {
        r.access_point->ssid = bad;
        CHECK(!validate(r).ok());
    }
    r = replace_ap;
    for (auto good : {std::string("a b!c~d?"), std::string(63, 'k')}) {
        r.access_point->passphrase = good;
        CHECK(validate(r).ok());
    }
    for (auto bad : {"", "1234567", " 2345678", "1234567 ", "1234567\t", "1234567\x7f", "1234567山"}) {
        r.access_point->passphrase = bad;
        CHECK(!validate(r).ok());
    }
    r.access_point->passphrase.assign(64, 'k');
    Fixture f;
    rejected(f.session.start(r));
    f.untouched();
}

void discover_and_share() {
    Fixture f;
    auto found = f.session.discover();
    CHECK(found.radio.ok() && found.radio.value.uplink == wan);
    CHECK(found.network.ok() && found.network.value.adapters.size() == 3);
    CHECK(f.session.discover(tun).radio.value.uplink == tun);
    f.untouched();
    f.radio.default_inspected = false;
    f.sharing.lag = 1;
    auto report = f.session.start(use_existing);
    CHECK(report.status.ok() && report.phase == Phase::sharing);
    CHECK(report.tun_id == tun && report.private_id == wifi);
    CHECK(report.gateway == "192.168.52.1");
    CHECK(f.radio.our_session && !f.radio.configured);
    CHECK(!f.session.start(replace_ap).status.ok());
    CHECK(f.session.report().phase == Phase::sharing);
    CHECK(!f.radio.stopped && !f.radio.configured);
    f.radio.info.clients = {{"02:00:00:00:00:11", {"192.168.52.11"}}};
    f.radio.info.client_count = 1;
    report = f.session.poll();
    CHECK(report.phase == Phase::sharing && report.status.ok());
    CHECK(report.max_clients == 8 && report.client_count == 1 && report.clients_available);
    CHECK(report.clients == f.radio.info.clients);
    f.radio.info.clients.clear();
    f.radio.info.clients_available = false;
    report = f.session.poll();
    CHECK(report.phase == Phase::sharing && !report.clients_available && report.clients.empty());
    CHECK(f.session.stop().phase == Phase::idle);
    CHECK(f.radio.stopped && !f.radio.our_session);
    CHECK(f.session.stop().phase == Phase::idle);
    CHECK(!f.radio.stopped_foreign && !f.radio.configured);
    CHECK(!f.radio.wrong_uplink && !f.radio.default_inspected);

    // Discovery may see another hotspot but must not disclose its clients.
    f.radio.info.power = Power::on;
    f.radio.info.clients = {{"02:00:00:00:00:12", {"192.168.52.12"}}};
    f.radio.info.clients_available = true;
    f.sharing.error = {Error::sharing_query};
    found = f.session.discover();
    CHECK(found.radio.ok() && !found.network.ok());
    CHECK(!found.radio.value.clients_available && found.radio.value.clients.empty());
    CHECK(!f.session.discover("invalid").radio.ok());
}

void denied_before_writes() {
    const auto denied = [](auto arrange) {
        Fixture f;
        arrange(f);
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.default_inspected);
        f.untouched();
    };
    denied([](Fixture& f) { f.trusted = false; });
    denied([](Fixture& f) { f.sharing.net.adapters.clear(); });
    denied([](Fixture& f) { f.sharing.net.adapters[0].up = false; });
    denied([](Fixture& f) { f.sharing.net.adapters[0].physical = true; });
    denied([](Fixture& f) { f.sharing.net.adapters[0].tunnel = false; });
    denied([](Fixture& f) { f.sharing.net.adapters[0].index = 0; });
    denied([](Fixture& f) { f.sharing.net.adapters[0].wifi = true; });
    denied([](Fixture& f) { f.sharing.net.adapters[2].id = tun; });
    denied([](Fixture& f) { f.sharing.net.shared_public = {wan}; });
    denied([](Fixture& f) { f.sharing.net.shared_private = {wifi}; });
    denied([](Fixture& f) {
        f.sharing.net.shared_public = {tun};
        f.sharing.net.shared_private = {wifi};
    });
    denied([](Fixture& f) { f.sharing.error = {Error::access_denied, 5}; });
    denied([](Fixture& f) { f.radio.inspect_error = {Error::no_profile}; });
    denied([](Fixture& f) { f.radio.info.uplink = wan; });
    denied([](Fixture& f) { f.radio.read_error = {Error::access_denied, 5}; });
    denied([](Fixture& f) { f.radio.throws = true; });
    denied([](Fixture& f) { f.sharing.throws = true; });
    for (auto cap : {Capability::unknown, Capability::policy, Capability::permission, Capability::hardware})
        denied([cap](Fixture& f) { f.radio.info.capability = cap; });
    for (auto power : {Power::on, Power::unknown, Power::starting, Power::stopping})
        denied([power](Fixture& f) { f.radio.info.power = power; });

    Fixture f;
    Session no_guard(f.radio, f.sharing, {}, [] {});
    rejected(no_guard.start(use_existing));
    Session guard_error(f.radio, f.sharing, [](std::string_view) -> bool {
        throw std::runtime_error(secret);
    }, [] {});
    rejected(guard_error.start(use_existing));
    rejected(f.session.start(replace_ap, [] { return true; }));
    f.untouched();
}

void ap_changes_and_races() {
    {
        Fixture f;
        f.radio.ap = custom;
        CHECK(f.session.start(replace_ap).phase == Phase::sharing);
        CHECK(f.session.stop().phase == Phase::idle);
        CHECK(!f.radio.configured && f.radio.ap == custom);
    }
    {
        Fixture f;
        CHECK(f.session.start(replace_ap).phase == Phase::sharing);
        CHECK(f.radio.ap == custom);
        CHECK(f.session.stop().phase == Phase::idle);
        CHECK(f.radio.ap == initial && !f.radio.stopped_foreign);
        CHECK(f.session.start(use_existing).phase == Phase::sharing);
        CHECK(f.session.stop().phase == Phase::idle);
    }
    {
        Fixture f;
        f.radio.configure_error = {Error::configure_failed, 123};
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.attempted && !f.radio.stopped);
        CHECK(f.radio.ap == initial);
    }
    {
        Fixture f;
        f.radio.ignore_change = true;
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.attempted && f.radio.ap == initial);
    }
    {
        Fixture f;
        f.radio.start_error = {Error::start_failed};
        rejected(f.session.start(replace_ap));
        CHECK(f.radio.ap == initial && !f.radio.stopped_foreign);
    }
    {
        Fixture f;
        f.radio.after_change = [&] { f.sharing.net.shared_public = {wan}; };
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.attempted && !f.radio.stopped);
        CHECK(f.sharing.net.shared_public == std::vector<std::string>{wan});
    }
    {
        Fixture f;
        f.radio.after_change = [&] { f.radio.info.power = Power::on; };
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.attempted && !f.radio.stopped);
        CHECK(f.radio.info.power == Power::on);
    }
    {
        Fixture f;
        f.radio.after_change = [&] { f.trusted = false; };
        rejected(f.session.start(replace_ap));
        CHECK(!f.radio.attempted && !f.radio.stopped && f.radio.ap == initial);
    }
    {
        Fixture f;
        rejected(f.session.start(replace_ap, [&] { return f.radio.ap == custom; }));
        CHECK(!f.radio.attempted && !f.radio.stopped && f.radio.ap == initial);
    }
    {
        Fixture f;
        rejected(f.session.start(replace_ap, [&] { return f.radio.our_session; }));
        CHECK(f.radio.attempted && f.radio.stopped && !f.radio.our_session);
        CHECK(!f.radio.stopped_foreign && f.radio.ap == initial);
    }
    {
        Fixture f;
        CHECK(f.session.start(replace_ap).phase == Phase::sharing);
        const AccessPoint external{"other-ap", "operator-updated", Band::ghz2_4};
        f.radio.ap = external;
        f.session.stop();
        CHECK(f.radio.ap == external);
    }
}

void topology_and_monitoring() {
    const auto mismatch = [](auto change) {
        Fixture f;
        f.radio.after_start = [&] { change(f.sharing.net); };
        rejected(f.session.start(use_existing));
        CHECK(f.radio.attempted && !f.radio.stopped_foreign && !f.radio.wrong_uplink);
    };
    mismatch([](Network& n) { n.shared_public = {wan}; });
    mismatch([](Network& n) { n.shared_public.push_back(wan); });
    mismatch([](Network& n) { n.shared_private.clear(); });
    mismatch([](Network& n) { n.shared_private.push_back(wan); });
    mismatch([](Network& n) { n.shared_private = {tun}; });
    mismatch([](Network& n) { n.adapters[1].index = n.adapters[0].index; });
    mismatch([](Network& n) { n.adapters[1].index = 0; });
    mismatch([](Network& n) { n.adapters[1].up = false; });
    mismatch([](Network& n) { n.adapters[1].physical = true; });
    mismatch([](Network& n) { n.adapters[1].wifi = false; });
    mismatch([](Network& n) { n.adapters[1].ipv4.clear(); });
    mismatch([](Network& n) {
        n.adapters[1].ipv4 = {"0.0.0.0", "127.0.0.1", "169.254.0.1", "224.1.2.3",
                              "255.255.255.255", "1.2.3.256", "10.20.30", "not-an-address"};
    });

    const auto lost = [](auto change) {
        Fixture f;
        CHECK(f.session.start(replace_ap).phase == Phase::sharing);
        change(f);
        rejected(f.session.poll());
        CHECK(!f.radio.stopped_foreign && !f.radio.wrong_uplink);
    };
    lost([](Fixture& f) { f.sharing.net.adapters[0].up = false; });
    lost([](Fixture& f) { ++f.sharing.net.adapters[0].index; });
    lost([](Fixture& f) { f.sharing.net.shared_public = {wan}; });
    lost([](Fixture& f) { f.sharing.net.shared_private.clear(); });
    lost([](Fixture& f) { f.sharing.error = {Error::sharing_query}; });
    lost([](Fixture& f) { f.sharing.throws = true; });

    Fixture f;
    CHECK(f.session.start(replace_ap).phase == Phase::sharing);
    f.trusted = false;
    rejected(f.session.poll());
    CHECK(f.radio.stopped && !f.radio.our_session);
    CHECK(f.radio.ap == initial);
}

void retry_cleanup() {
    Fixture f;
    CHECK(f.session.start(replace_ap).phase == Phase::sharing);
    f.radio.stop_error = {Error::stop_failed, 5};
    auto pending = f.session.stop();
    CHECK(pending.phase == Phase::cleanup_required && !pending.cleanup.ok());
    CHECK(f.radio.our_session && f.radio.ap == custom);
    CHECK(!f.session.start(use_existing).status.ok());
    f.radio.stop_error = {};
    CHECK(f.session.stop().phase == Phase::idle);
    CHECK(f.radio.ap == initial && !f.radio.our_session && !f.radio.stopped_foreign);
    CHECK(f.session.stop().phase == Phase::idle && !f.radio.stopped_foreign);

    // The radio is already off when restoring the AP fails. A retry must
    // only restore settings, without stopping a second session.
    CHECK(f.session.start(replace_ap).phase == Phase::sharing);
    f.radio.configure_error = {Error::configure_failed};
    pending = f.session.stop();
    CHECK(pending.phase == Phase::cleanup_required && !pending.cleanup.ok());
    CHECK(!f.radio.our_session && f.radio.ap == custom);
    f.radio.configure_error = {};
    CHECK(f.session.stop().phase == Phase::idle);
    CHECK(f.radio.ap == initial && !f.radio.stopped_foreign);
}

void forwarding_lifecycle() {
    {
        ProtectedFixture f;
        CHECK(f.session.discover(tun).radio.ok());
        f.trace("");
        f.sharing.lag = 2;
        CHECK(f.session.start(replace_ap).active());
        const ForwardPath expected{101, 102, 41, 42, "192.168.52.1", 24};
        CHECK(f.guard->last == expected);
        f.trace("RCSA");
        CHECK(f.session.poll().active() && f.guard->last == expected);
        CHECK(f.session.stop().ok());
        f.trace("RCSAAVXUL");
        CHECK(!f.guard->held && !f.guard->permitted);
        CHECK(f.session.start(use_existing).active() && f.session.stop().ok());
        f.trace("RCSAAVXULRSAVXL");
    }
    for (bool throws : {false, true}) {
        ProtectedFixture f;
        f.guard->deny_reserve = true;
        f.guard->throw_reserve = throws;
        const auto failed = f.session.start(replace_ap);
        rejected(failed);
        CHECK(failed.status.error == (throws ? Error::internal : Error::forwarding_denied));
        f.trace("R");
        CHECK(!f.guard->held && !f.radio.configured && !f.radio.attempted);

        ProtectedFixture g;
        g.guard->deny_allow = true;
        g.guard->throw_allow = throws;
        rejected(g.session.start(replace_ap));
        g.trace("RCSAVXUL");
        CHECK(!g.guard->held && !g.guard->permitted);

        ProtectedFixture h;
        CHECK(h.session.start(use_existing).active());
        h.guard->deny_allow = true;
        h.guard->throw_allow = throws;
        rejected(h.session.poll());
        h.trace("RSAAVXL");
    }
    {
        ProtectedFixture f;
        rejected(f.session.start(replace_ap, [&] { return f.guard->held; }));
        f.trace("RVL");
        rejected(f.session.start(use_existing, [&] { return !f.session.report().private_id.empty(); }));
        f.trace("RVLRSVXL");
        CHECK(f.session.start(use_existing).active());
        rejected(f.session.poll([] { return true; }));
        f.trace("RVLRSVXLRSAVXL");
    }
    {
        ProtectedFixture f;
        f.radio.after_start = [] { throw std::runtime_error(secret); };
        rejected(f.session.start(use_existing));
        f.trace("RSVXL");
        CHECK(!f.radio.stopped_foreign);
    }
    {
        ProtectedFixture f;
        f.radio.after_change = [&] { ++f.sharing.net.adapters[0].luid; };
        rejected(f.session.start(replace_ap));
        f.trace("RCVUL");
    }
}

void forwarding_identity() {
    {
        ProtectedFixture f;
        f.sharing.net.adapters[0].luid = 0;
        rejected(f.session.start(replace_ap));
        f.trace("");
    }
    const auto reject_gateway = [](const char* gateway, std::uint8_t prefix) {
        ProtectedFixture f;
        auto& card = f.sharing.net.adapters[1];
        card.ipv4 = {gateway};
        card.ipv4_prefix = {prefix};
        rejected(f.session.start(use_existing));
        f.trace("RSVXL");
    };
    reject_gateway("192.168.52.1", 0);
    reject_gateway("192.168.52.1", 15);
    reject_gateway("172.16.0.1", 11);
    reject_gateway("172.32.0.1", 24);
    reject_gateway("10.1.2.3", 7);
    reject_gateway("10.1.2.3", 31);
    reject_gateway("10.1.2.64", 26);
    reject_gateway("10.1.2.127", 26);
    reject_gateway("203.0.113.1", 24);
    const auto valid = [](const char* gateway, std::uint8_t prefix) {
        ProtectedFixture f;
        auto& card = f.sharing.net.adapters[1];
        card.ipv4 = {"169.254.1.1", gateway};
        card.ipv4_prefix = {16, prefix};
        CHECK(f.session.start(use_existing).active());
        CHECK(f.guard->last.prefix == prefix && f.guard->last.gateway == gateway);
        CHECK(f.session.stop().ok());
        f.trace("RSAVXL");
    };
    valid("10.1.2.255", 8);
    valid("172.31.255.254", 12);
    valid("192.168.1.1", 16);
    valid("192.168.52.2", 30);

    const auto changed = [](auto mutate) {
        ProtectedFixture f;
        auto& cards = f.sharing.net.adapters;
        CHECK(f.session.start(use_existing).active());
        mutate(cards);
        rejected(f.session.poll());
        f.trace("RSAVXL"); // A changed path never gets a second allow.
    };
    changed([](auto& n) { n[0].luid = 201; });
    changed([](auto& n) { n[1].luid = 202; });
    changed([](auto& n) { n[1].luid = 0; });
    changed([](auto& n) { n[1].index = 203; });
    changed([](auto& n) { n[2].luid = n[1].luid; });
    changed([](auto& n) { n[2].index = n[0].index; });
    changed([](auto& n) { n[1].ipv4.front() = "192.168.52.2"; });
    changed([](auto& n) { n[1].ipv4_prefix.front() = 25; });
    changed([](auto& n) { n[1].ipv4_prefix.clear(); });
    changed([](auto& n) {
        n[1].ipv4.push_back("10.1.1.1");
        n[1].ipv4_prefix.push_back(24);
    });
}

void forwarding_cleanup() {
    {
        ProtectedFixture f;
        CHECK(f.session.start(use_existing).active());
        f.radio.stop_error = {Error::stop_failed};
        CHECK(f.session.stop().phase == Phase::cleanup_required);
        f.trace("RSAVX");
        CHECK(f.guard->held && !f.guard->permitted);
        f.radio.stop_error = {};
        CHECK(f.session.stop().phase == Phase::idle);
        f.trace("RSAVXXL");
    }
    {
        ProtectedFixture f;
        CHECK(f.session.start(use_existing).active());
        f.sharing.throws = true;
        CHECK(f.session.poll().phase == Phase::cleanup_required);
        f.trace("RSAVX");
        CHECK(f.guard->held && !f.guard->permitted);
        f.sharing.throws = false;
        CHECK(f.session.stop().phase == Phase::idle);
        f.trace("RSAVXL");
    }
    {
        ProtectedFixture f;
        CHECK(f.session.start(replace_ap).active());
        f.radio.after_stop = [&] { f.sharing.net.shared_public = {wan}; };
        CHECK(f.session.stop().phase == Phase::cleanup_required);
        f.trace("RCSAVXU");
        CHECK(f.guard->held && !f.guard->permitted);
        f.sharing.net.shared_public.clear();
        CHECK(f.session.stop().phase == Phase::idle);
        f.trace("RCSAVXUL");
    }
    {
        ProtectedFixture f;
        f.radio.start_error = {Error::timeout};
        f.radio.pending_start = true;
        CHECK(f.session.start(use_existing).phase == Phase::cleanup_required);
        f.trace("RSVX");
        CHECK(f.guard->held && !f.guard->permitted);
        f.radio.pending_start = false;
        f.radio.our_session = true;
        f.radio.info.power = Power::on;
        CHECK(f.session.stop().phase == Phase::idle);
        f.trace("RSVXXL");
    }
    FakeSharing sharing;
    FakeRadio radio(sharing);
    auto guard = std::make_shared<FakeForward>(radio);
    {
        Session session(radio, sharing, [](auto id) { return id == tun; }, [] {}, guard);
        CHECK(session.start(use_existing).active());
        radio.stop_error = {Error::stop_failed};
    }
    CHECK(guard->held && !guard->permitted && !guard->unsafe);
    CHECK(guard->log() == "RAV"); // Destruction cannot prove the hotspot stopped.
}

template<class Case>
void stop_confirmation() {
    // Both ordinary and strict callers use the same positive evidence.
    {
        Case f;
        CHECK(f.session.report().stopped_confirmed);
        const auto refused = f.session.start(use_existing, [] { return true; });
        CHECK(refused.stopped_confirmed && !f.radio.attempted);
        bool during_start = true;
        f.radio.before_start_result = [&] { during_start = f.session.report().stopped_confirmed; };
        const auto live = f.session.start(use_existing);
        CHECK(!during_start && live.active() && !live.stopped_confirmed);
        CHECK(!f.session.poll().stopped_confirmed);
        CHECK(!f.session.start(use_existing).stopped_confirmed);
        f.radio.stop_error = {Error::stop_failed};
        const auto failed = f.session.stop();
        CHECK(!failed.stopped_confirmed && failed.phase == Phase::cleanup_required);
        f.radio.stop_error = {};
        CHECK(f.session.stop().stopped_confirmed && f.radio.stop_calls == 2);
    }
    {
        Case f;
        f.radio.start_error = {Error::hotspot_busy};
        f.radio.before_start_result = [&] { f.radio.info.power = Power::on; };
        const auto failed = f.session.start(use_existing);
        CHECK(!failed.stopped_confirmed && failed.phase == Phase::cleanup_required);
        CHECK(f.radio.stop_calls == 0);
        f.radio.info.power = Power::off;
        CHECK(f.session.stop().stopped_confirmed && f.radio.stop_calls == 0);
    }
    {
        Case f;
        CHECK(f.session.start(use_existing).active());
        f.radio.stop_error = {Error::ownership_lost};
        const auto lost = f.session.stop();
        CHECK(!lost.stopped_confirmed && lost.phase == Phase::cleanup_required);
        CHECK(lost.cleanup.error == Error::ownership_lost);
        f.radio.stop_error = {};
        f.radio.our_session = false; // A new owner must never be stopped on retry.
        CHECK(!f.session.stop().stopped_confirmed && f.radio.stop_calls == 1);
        f.radio.info.power = Power::off;
        f.sharing.net.shared_public.clear();
        CHECK(!f.session.stop().stopped_confirmed); // Only one half of ICS cleared.
        f.sharing.net.shared_private.clear();
        CHECK(f.session.stop().stopped_confirmed);
        CHECK(!f.radio.stopped_foreign && f.radio.stop_calls == 1);
    }
    {
        Case f;
        CHECK(f.session.start(use_existing).active());
        f.radio.our_session = false;
        f.radio.info.uplink = wan;
        const auto replaced = f.session.poll();
        CHECK(!replaced.stopped_confirmed && replaced.phase == Phase::cleanup_required);
        CHECK(f.radio.stop_calls == 0);
        f.radio.info.uplink = tun;
        f.radio.info.power = Power::off;
        f.sharing.net.shared_public.clear();
        f.sharing.net.shared_private.clear();
        CHECK(f.session.stop().stopped_confirmed && f.radio.stop_calls == 0);
    }
    {
        Case f;
        CHECK(f.session.start(replace_ap).active());
        const AccessPoint external{"operator", "operator-key", Band::automatic};
        f.radio.ap = external;
        f.radio.after_stop = [&] { f.sharing.net.shared_public = {tun}; };
        const auto pending = f.session.stop();
        CHECK(pending.phase == Phase::cleanup_required && !pending.stopped_confirmed);
        CHECK(f.radio.ap == external && pending.cleanup.error == Error::sharing_busy);
        f.sharing.net.shared_public.clear();
        f.sharing.error = {Error::sharing_query};
        CHECK(!f.session.stop().stopped_confirmed);
        f.sharing.error = {};
        const auto safe = f.session.stop();
        CHECK(safe.stopped_confirmed && safe.phase == Phase::idle);
        CHECK(safe.cleanup.error == Error::restore_conflict && f.radio.ap == external);
        CHECK(f.radio.stop_calls == 1);
    }
    {
        Case f;
        f.radio.after_stop = [] { throw std::runtime_error(secret); };
        const auto cancelled = f.session.start(use_existing, [&] { return f.radio.our_session; });
        CHECK(cancelled.status.error == Error::cancelled && !cancelled.stopped_confirmed);
        CHECK(cancelled.phase == Phase::cleanup_required && f.radio.stop_calls == 1);
        f.radio.info.power = Power::unknown;
        CHECK(!f.session.stop().stopped_confirmed && f.radio.stop_calls == 1);
        f.radio.info.power = Power::off;
        CHECK(f.session.stop().stopped_confirmed && f.radio.stop_calls == 1);
    }
    {
        Case f;
        f.radio.after_start = [] { throw std::runtime_error(secret); };
        f.radio.pending_stops = 1;
        const auto pending = f.session.start(use_existing);
        CHECK(!pending.stopped_confirmed && pending.phase == Phase::cleanup_required);
        CHECK(pending.status.error == Error::internal && pending.cleanup.error == Error::timeout);
        CHECK(f.session.stop().stopped_confirmed && !f.radio.our_session);
    }
}

void shutdown_on_scope_exit() {
    FakeSharing sharing;
    FakeRadio radio(sharing);
    {
        Session session(radio, sharing, [](std::string_view id) { return id == tun; }, [] {});
        CHECK(session.start(replace_ap).phase == Phase::sharing);
    }
    CHECK(radio.stopped && !radio.our_session && !radio.stopped_foreign);
    CHECK(radio.ap == initial);
}

void late_completion() {
    // The OS has not returned a final result when the first timeout is reported.
    Fixture f;
    f.radio.start_error = {Error::timeout};
    f.radio.pending_start = true;
    auto r = f.session.start(replace_ap);
    CHECK(!r.ok() && !r.active() && r.status.error == Error::timeout);
    CHECK(!r.stopped_confirmed);
    CHECK(r.phase == Phase::cleanup_required && r.cleanup.error == Error::timeout);
    CHECK(!f.radio.stopped && f.radio.ap == custom);
    CHECK(!f.session.start(use_existing).ok());
    CHECK(f.session.discover().radio.status.error == Error::busy);
    f.radio.pending_start = false;
    f.radio.our_session = true; // the delayed start now reports success
    f.radio.info.power = Power::on;
    f.radio.pending_stops = 1;
    r = f.session.stop();
    CHECK(r.phase == Phase::cleanup_required && !r.stopped_confirmed && f.radio.ap == custom);
    r = f.session.stop();
    CHECK(r.phase == Phase::idle && r.status.error == Error::timeout && r.cleanup.ok());
    CHECK(r.stopped_confirmed);
    CHECK(!f.radio.stopped_foreign && f.radio.stopped && f.radio.ap == initial);

    Fixture changed;
    CHECK(changed.session.start(replace_ap).active());
    changed.radio.ap = {"new-name", "changed-by-owner", Band::automatic};
    const auto conflict = changed.session.stop();
    CHECK(!conflict.ok() && conflict.cleanup.error == Error::restore_conflict);
    CHECK(changed.radio.ap.ssid == "new-name");

    Fixture busy;
    busy.radio.start_error = {Error::hotspot_busy};
    rejected(busy.session.start(replace_ap));
    CHECK(!busy.radio.stopped && busy.radio.ap == initial);
    Fixture blocked;
    blocked.radio.info.capability = Capability::permission;
    blocked.radio.info.power = Power::unknown;
    CHECK(blocked.session.start(use_existing).status.error == Error::access_denied);
    blocked.untouched();
}
} // namespace

int main() {
    try {
        inputs();
        discover_and_share();
        denied_before_writes();
        ap_changes_and_races();
        topology_and_monitoring();
        retry_cleanup();
        forwarding_lifecycle();
        forwarding_identity();
        forwarding_cleanup();
        stop_confirmation<Fixture>();
        stop_confirmation<ProtectedFixture>();
        late_completion();
        shutdown_on_scope_exit();
        std::cout << checks << " offline hotspot checks passed\n";
        return 0;
    } catch (const Failure& failure) {
        std::cerr << "Session test failed on line " << failure.line << '\n';
    } catch (...) {
        std::cerr << "Unexpected exception from session\n";
    }
    return 1;
}
