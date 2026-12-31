#include <fc/hotspot_service.h>
#include <fc/hotspot_preview.h>
#include <atomic>
#include <chrono>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
using namespace fc::hotspot;
using namespace std::chrono_literals;
constexpr auto tun = "12345678-0000-1000-8000-000000000001";
constexpr auto wifi = "12345678-0000-1000-8000-000000000002";
constexpr auto wan = "12345678-0000-1000-8000-000000000003";
#define CHECK(condition) do { if (!(condition)) throw __LINE__; } while (false)

struct Trace {
    std::atomic<int> inspected{}, started{}, stopped{}, foreign{}, wrong_thread{};
    std::atomic<bool> ready{true}, delayed{false};
    std::promise<void> release;
};

struct Forwarding final : ForwardGuard {
    Trace& trace;
    std::atomic<int> reservations{}, renewals{}, revocations{}, releases{}, violations{};
    explicit Forwarding(Trace& value) : trace(value) {}
    bool reserve(std::uint64_t luid) override {
        if (luid != 105 || trace.started != trace.stopped) ++violations;
        ++reservations;
        return true;
    }
    bool allow(const ForwardPath& path) override {
        const ForwardPath wanted{105, 106, 5, 6, "192.168.123.1", 24};
        if (path != wanted || trace.started == trace.stopped) ++violations;
        ++renewals;
        return true;
    }
    void revoke() noexcept override {
        if (trace.started == trace.stopped) ++violations;
        ++revocations;
    }
    void release() noexcept override {
        if (trace.started != trace.stopped || revocations <= releases) ++violations;
        ++releases;
    }
};

struct MemoryOnly final : Platform, Radio, Sharing {
    Trace& trace;
    bool running = false;
    std::thread::id worker = std::this_thread::get_id();

    explicit MemoryOnly(Trace& shared) : trace(shared) {}
    Radio& radio() override { return *this; }
    Sharing& sharing() override { return *this; }
    void verify_thread() {
        if (worker != std::this_thread::get_id()) ++trace.wrong_thread;
    }
    Result<Network> snapshot() override {
        verify_thread();
        Network n{{{tun, "tun", 5, 53, true, false, true, false, {"198.18.0.1"}, 105, {30}},
                   {wifi, "wifi", 6, 71, true, false, false, true, {"192.168.123.1"}, 106, {24}}}, {}, {}};
        if (running) { n.shared_public = {tun}; n.shared_private = {wifi}; }
        return {{}, std::move(n)};
    }
    Result<RadioInfo> inspect(std::string_view id) override {
        verify_thread();
        ++trace.inspected;
        RadioInfo radio;
        radio.power = running ? Power::on : Power::off;
        radio.capability = Capability::enabled;
        radio.uplink = id.empty() ? wan : id;
        return {{}, std::move(radio)};
    }
    Result<AccessPoint> read_ap(std::string_view) override { ++trace.foreign; return {}; }
    Status configure(std::string_view, const AccessPoint&) override { ++trace.foreign; return {}; }
    Status start(std::string_view id) override {
        verify_thread();
        if (id != tun || running) ++trace.foreign;
        ++trace.started;
        if (trace.delayed) trace.release.get_future().wait_for(3s);
        running = true;
        return {};
    }
    Status stop(std::string_view id) override {
        verify_thread();
        if (id != tun || !running) ++trace.foreign;
        ++trace.stopped;
        running = false;
        return {};
    }
};

template<class F> void until(F condition) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!condition()) {
        CHECK(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(1ms);
    }
}

void run() {
    Trace t;
    auto factory = [&] { return std::make_unique<MemoryOnly>(t); };
    auto guard = [&](std::string_view id) { return id == tun && t.ready.load(); };
    const Request request{tun, {}};
    {
        Service s(factory, guard);
        CHECK(s.snapshot().session.phase == Phase::idle && t.inspected == 0);
        CHECK(!s.snapshot().start_dispatched);
        CHECK(s.request_discovery("invalid").error == Error::invalid_input);
        CHECK(s.request_discovery().ok());
        until([&] { return s.snapshot().discovery.has_value(); });
        CHECK(s.snapshot().discovery->radio.value.uplink == wan);
        CHECK(!s.snapshot().start_dispatched);
        CHECK(t.started == 0 && t.stopped == 0);
        CHECK(s.request_start(request).ok());
        until([&] { return s.snapshot().session.phase == Phase::sharing; });
        CHECK(s.snapshot().session.gateway == "192.168.123.1");
        CHECK(s.request_discovery().error == Error::busy);
        CHECK(s.request_start(request).error == Error::busy);
        t.ready = false;
        until([&] { return s.snapshot().session.status.error == Error::lost_uplink; });
        CHECK(s.snapshot().session.phase == Phase::idle && t.stopped == 1);
        CHECK(s.snapshot().start_dispatched);
        t.ready = true;
        t.delayed = true;
        CHECK(s.request_start(request).ok());
        until([&] { return t.started == 2; });
        s.request_stop();
        CHECK(s.request_start(request).error == Error::busy);
        t.release.set_value();
        until([&] { return s.snapshot().pending == Operation::none; });
        CHECK(s.snapshot().session.phase == Phase::idle && t.stopped == 2);
        t.delayed = false;
        CHECK(s.request_start(request).ok());
        until([&] { return s.snapshot().session.phase == Phase::sharing; });
    }
    CHECK(t.stopped == 3 && t.foreign == 0 && t.wrong_thread == 0);
    Trace strict;
    auto forwarding = std::make_shared<Forwarding>(strict);
    {
        Service service([&] { return std::make_unique<MemoryOnly>(strict); }, guard, forwarding);
        CHECK(service.request_start(request).ok());
        until([&] { return forwarding->renewals >= 2; });
        CHECK(service.snapshot().session.active());
        CHECK(forwarding->reservations == 1 && forwarding->revocations == 0);
    }
    CHECK(strict.stopped == 1 && forwarding->revocations == 1 && forwarding->releases == 1);
    CHECK(forwarding->violations == 0 && strict.wrong_thread == 0);

    Service broken([]() -> std::unique_ptr<Platform> { throw Status{Error::access_denied, 99}; }, guard);
    until([&] { return !broken.snapshot().worker.ok(); });
    CHECK(broken.request_start(request).error == Error::access_denied);
    CHECK(broken.snapshot().worker.native_code == 99);
    CHECK(!broken.snapshot().start_dispatched);

    // The request can be accepted before the platform factory fails.
    {
        std::promise<void> release;
        auto gate = release.get_future().share();
        Service unavailable([gate]() -> std::unique_ptr<Platform> {
            gate.wait_for(3s);
            return {};
        }, guard);
        CHECK(unavailable.request_start(request).ok());
        const auto queued = unavailable.snapshot();
        CHECK(!queued.start_dispatched && queued.pending == Operation::starting);
        release.set_value();
        until([&] { return !unavailable.snapshot().worker.ok(); });
        const auto failed = unavailable.snapshot();
        CHECK(!failed.start_dispatched && failed.pending == Operation::none);
        CHECK(failed.worker.error == Error::unavailable && failed.revision > queued.revision);
    }
    {
        Trace slow;
        slow.delayed = true;
        Service held([&] { return std::make_unique<MemoryOnly>(slow); }, guard);
        CHECK(held.request_start(request).ok());
        until([&] { return slow.started == 1; });
        const auto in_flight = held.snapshot();
        CHECK(in_flight.start_dispatched && in_flight.pending == Operation::starting);
        held.request_stop();
        slow.release.set_value();
        until([&] { return held.snapshot().pending == Operation::none; });
        CHECK(held.snapshot().start_dispatched && slow.stopped == 1);
    }

    auto controls = std::make_shared<preview::Controls>();
    auto demo = preview::make_service(controls);
    const auto idle = [&] { return demo->snapshot().pending == Operation::none; };
    controls->sharing_busy = true;
    CHECK(demo->request_start({preview::tunnel, {}}).ok());
    until(idle);
    CHECK(demo->snapshot().session.status.error == Error::sharing_busy);
    CHECK(demo->snapshot().start_dispatched); // Even a rejected preflight entered Session::start.
    controls->sharing_busy = false;
    CHECK(demo->request_start({preview::tunnel, AccessPoint{"离线演示", "preview-only", Band::ghz5}}).ok());
    until(idle);
    const auto live = demo->snapshot();
    CHECK(live.session.active() && live.session.clients.size() == 3);
    controls->clients = 1;
    until([&] { return demo->snapshot().session.clients.size() == 1; });
    controls->tunnel_ready = false;
    until([&] { return demo->snapshot().session.phase == Phase::idle; });
    CHECK(demo->snapshot().session.status.error == Error::lost_uplink);
    CHECK(demo->snapshot().session.cleanup.ok());
    controls->tunnel_ready = true;
    CHECK(demo->request_start({preview::tunnel, {}}).ok());
    until(idle);
    CHECK(demo->snapshot().session.active());
    demo->request_stop();
    until(idle);
    CHECK(demo->snapshot().session.phase == Phase::idle);
}
} // namespace

int main() {
    try { run(); }
    catch (int line) { std::cerr << "Check failed at line " << line << '\n'; return 1; }
    catch (...) { std::cerr << "Unexpected test failure\n"; return 1; }
    std::cout << "Offline service lifecycle passed\n";
}
