#include "system_proxy.h"
#include "system_proxy_store.h"
#include "process_handoff.h"
#include <wininet.h>
#include <chrono>
#include <fstream>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace fc;
using namespace fc::proxy_detail;
namespace fs = std::filesystem;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "system_proxy.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

// The test executable does not include system_proxy_windows.cpp or link
// WinINet. No production preferences, sockets, network or real core.
constexpr SpeedRoute route{37, 18181, 71, 4};
const Settings original{PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT,
    L"old.invalid:1080", L"本地;*.test", L"https://example.invalid/pac"};
const Settings foreign{PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, L"127.0.0.1:1090", L"<local>", L""};

struct Fake : Platform {
    Settings current = original;
    std::optional<Record> storage;
    bool accessible = true, writable = true, readable = true, ready = true, owned = true;
    bool live = false, observed_busy = false;
    int writes = 0, reads = 0, launches = 0;
    std::function<bool(const Settings&)> on_write;
    std::function<void()> on_watch;
    std::optional<Settings> read() override {
        ++reads;
        if (!readable) return {};
        return current;
    }
    bool write(const Settings& value) override {
        CHECK(storage.has_value()); // never touch the OS without a durable record
        ++writes;
        if (on_write) return on_write(value);
        current = value;
        return true;
    }
    bool load(std::optional<Record>& record) override {
        record = storage;
        return accessible;
    }
    bool save(const Record& record) override {
        if (storage || !writable) return false;
        storage = record;
        return true;
    }
    bool clear() override {
        storage.reset();
        live = false;
        return true;
    }
    bool watch(const SpeedRoute& r) override {
        CHECK(r == route && storage.has_value() && !live);
        ++launches;
        if (on_watch) on_watch();
        return live = ready;
    }
    bool watching() override { return live; }
    bool owns(const SpeedRoute& r, bool busy) override {
        observed_busy |= busy;
        return owned && r.pid == route.pid && r.port == route.port && r.instance == route.instance;
    }
};

void standard() {
    Fake os;
    SystemProxy proxy(os);
    CHECK(proxy.recover().empty() && proxy.poll(route).empty() && proxy.disable().empty());
    CHECK(!os.reads && !os.writes && !os.launches && !proxy.active());
    CHECK(proxy.preflight().empty() && !os.storage && !os.writes);
    CHECK(proxy.enable(route).empty() && proxy.active());
    CHECK(os.current.server == L"127.0.0.1:18181" && os.current.flags == 3);
    CHECK(os.current.pac == original.pac && os.current.bypass.find(L"localhost") != std::wstring::npos);
    CHECK(os.storage == Record{original, route.port} && os.launches == 1);
    CHECK(proxy.enable(route).empty() && os.writes == 1);
    CHECK(proxy.poll({}, true).empty() && os.observed_busy);
    auto updated = route;
    ++updated.applied;
    CHECK(proxy.poll(updated).empty() && proxy.active() && os.writes == 1);
    CHECK(proxy.disable().empty() && !proxy.active() && os.current == original);
    CHECK(proxy.disable().empty() && !os.storage && !os.live && os.writes == 2);
}

void refuse() {
    for (auto flags : {0u, 2u, 3u, 5u, 7u, 10u, 12u, 15u, 17u}) {
        Fake os;
        SystemProxy proxy(os);
        os.current.flags = flags;
        if (flags == 3) os.current.server = L"127.0.0.1:18181";
        CHECK(proxy.preflight() == "sysproxy.conflict");
        CHECK(proxy.enable(route) == "sysproxy.conflict");
        CHECK(!os.storage && !os.writes && !os.launches && !proxy.active());
    }
    Fake os;
    SystemProxy proxy(os);
    os.accessible = false;
    CHECK(proxy.recover() == "sysproxy.journal");
    CHECK(proxy.enable(route) == "sysproxy.journal");
    os.accessible = true;
    os.readable = false;
    CHECK(proxy.enable(route) == "sysproxy.read");
    os.readable = true;
    os.writable = false;
    CHECK(proxy.enable(route) == "sysproxy.journal");
    os.writable = true;
    os.ready = false;
    CHECK(proxy.enable(route) == "sysproxy.guard");
    os.ready = true;
    os.on_watch = [&] { os.current = foreign; };
    CHECK(proxy.enable(route) == "sysproxy.changed");
    CHECK(!os.writes && !os.storage && os.current == foreign);
    os.current = original;
    os.on_watch = [&] { os.owned = false; };
    CHECK(proxy.enable(route) == "sysproxy.listener");
    CHECK(proxy.enable(route) == "sysproxy.listener");
    CHECK(proxy.enable({}) == "sysproxy.listener");
    CHECK(!os.writes && !os.storage && !proxy.active());
}

void transitions() {
    for (int n = 0; n < 6; ++n) {
        Fake os;
        SystemProxy proxy(os);
        CHECK(proxy.enable(route).empty());
        auto r = route;
        if (n == 0) ++r.port;
        if (n == 1) ++r.pid;
        if (n == 2) ++r.instance;
        if (n == 3) os.owned = false;
        if (n == 5) os.live = false;
        const auto result = n == 3 || n == 4 ? proxy.poll({}, n == 3) : proxy.poll(r);
        CHECK(result == (n == 5 ? "sysproxy.guard" : "sysproxy.listener"));
        CHECK(!proxy.active() && os.current == original && !os.storage && !os.live);
    }
    for (int n = 0; n < 4; ++n) {
        Fake os;
        SystemProxy proxy(os);
        CHECK(proxy.enable(route).empty());
        if (n == 0) os.current = foreign;
        if (n == 1) os.current.flags = 1;
        if (n == 2) os.current.pac.clear();
        if (n == 3) os.current.bypass.clear();
        const auto external = os.current;
        CHECK((n % 2 ? proxy.disable() : proxy.poll(route)) == "sysproxy.changed");
        CHECK(!proxy.active() && !os.storage && os.current == external && os.writes == 1);
        CHECK(proxy.disable().empty() && os.writes == 1);
    }
}

void retry() {
    Fake os;
    SystemProxy proxy(os);
    os.on_write = [&](const Settings& value) {
        os.current = value;
        return false; // failure after commit
    };
    CHECK(proxy.enable(route) == "sysproxy.apply" && !proxy.active());
    CHECK(os.writes == 2 && !os.storage && os.current == original);
    os.on_write = [](const Settings&) { return true; }; // ignored write
    CHECK(proxy.enable(route) == "sysproxy.apply" && !os.storage);
    os.on_write = [&](const Settings& value) {
        os.current = value;
        os.readable = false;
        return true;
    };
    CHECK(proxy.enable(route) == "sysproxy.restore" && os.storage && proxy.active());
    os.on_write = {};
    os.readable = true;
    CHECK(proxy.poll(route).empty() && !os.storage && !proxy.active() && os.current == original);
    CHECK(proxy.enable(route).empty());
    os.on_write = [](const Settings&) { return false; };
    CHECK(proxy.disable() == "sysproxy.restore" && os.storage && proxy.active());
    os.current = foreign;
    const auto writes = os.writes;
    CHECK(proxy.poll(route) == "sysproxy.changed" && !os.storage && !proxy.active());
    CHECK(os.current == foreign && os.writes == writes);
}

void crash() {
    for (int n = 0; n < 3; ++n) {
        Fake os;
        {
            SystemProxy initial(os);
            CHECK(initial.enable(route).empty());
        }
        SystemProxy recovered(os);
        if (n == 0) os.current = original; // before write or after restore
        if (n == 1) os.current = foreign;
        if (n == 2) {
            os.readable = false;
            CHECK(recovered.recover() == "sysproxy.restore" && os.storage && recovered.restoring());
            os.readable = true;
            CHECK(recovered.poll({}).empty() && !recovered.restoring());
        }
        CHECK(recovered.recover() == (n == 1 ? "sysproxy.changed" : ""));
        CHECK(os.current == (n == 1 ? foreign : original) && os.writes == (n == 2 ? 2 : 1));
        CHECK(!os.storage && !recovered.active() && recovered.recover().empty());
    }
    Fake os;
    SystemProxy proxy(os);
    os.storage = Record{foreign, route.port};
    CHECK(proxy.recover() == "sysproxy.journal" && os.storage && !os.writes);
    os.storage = Record{original, 0};
    CHECK(proxy.recover() == "sysproxy.journal" && !os.writes);
}

void asynchronous() {
    using namespace std::chrono_literals;
    Fake os;
    SystemProxy proxy(os);
    std::promise<void> entered, release;
    auto started = entered.get_future();
    auto resume = release.get_future();
    const auto owner = std::this_thread::get_id();
    os.on_watch = [&] {
        entered.set_value();
        CHECK(resume.wait_for(5s) == std::future_status::ready);
    };
    os.on_write = [&](const Settings& value) {
        CHECK(std::this_thread::get_id() != owner);
        os.current = value;
        return true;
    };
    AsyncSystemProxy work(proxy);
    const auto result = [](AsyncSystemProxy& operation) {
        const auto limit = std::chrono::steady_clock::now() + 5s;
        while (std::chrono::steady_clock::now() < limit) {
            if (auto key = operation.poll()) return *key;
            std::this_thread::yield();
        }
        throw std::runtime_error("proxy operation did not finish");
    };

    CHECK(!work.busy() && !work.poll());
    CHECK(work.begin_enable(route));
    CHECK(started.wait_for(2s) == std::future_status::ready);
    // The recovery handshake is blocked. Polling and rejecting concurrent
    // work must still complete on the caller without releasing the worker.
    CHECK(work.busy() && !work.poll());
    CHECK(!work.begin_enable(route) && !work.begin_disable() && !work.begin_recover());
    release.set_value();
    CHECK(result(work).empty() && !work.busy() && !work.poll());
    CHECK(proxy.active() && os.writes == 1 && os.launches == 1);
    CHECK(work.begin_watch(route) && result(work).empty() && proxy.active());
    CHECK(work.begin_disable() && result(work).empty());
    CHECK(!proxy.active() && os.current == original && !os.storage);

    os.on_watch = [&] { os.current = foreign; };
    CHECK(work.begin_enable(route) && result(work) == "sysproxy.changed");
    CHECK(os.current == foreign && !os.storage && !proxy.active() && os.writes == 2);
    os.current = original;
    os.on_watch = {};
    CHECK(work.begin_enable(route));
    work.wait();
    CHECK(!work.busy() && !work.poll() && proxy.active() && os.storage);
    // A fresh controller can recover the previous process's journal.
    SystemProxy recovered(os);
    AsyncSystemProxy recovery(recovered);
    CHECK(recovery.begin_recover() && result(recovery).empty());
    CHECK(!os.storage && os.current == original && os.writes == 4);
    os.on_write = [&](const Settings& value) {
        os.current = value;
        if (value != original) throw std::runtime_error("failure after write");
        return true;
    };
    CHECK(recovery.begin_enable(route) && result(recovery) == "sysproxy.apply");
    CHECK(!recovered.active() && !os.storage && os.current == original);
}

void journal(const fs::path& image) {
    const auto root = image.parent_path() / (L"proxy-test-" + std::to_wstring(GetCurrentProcessId()));
    CHECK(fs::create_directory(root));
    const auto path = root / L"offline.bin";
    const Record record{original, route.port};
    std::optional<Record> copy;
    Journal second(path);
    {
        Journal first(path);
        CHECK(first.load(copy) && !copy);
        CHECK(first.save(record));
        CHECK(!second.load(copy) && !second.save(record));
    }
    CHECK(second.load(copy) && copy == record);
    CHECK(second.clear() && !fs::exists(path));
    std::ofstream(path, std::ios::binary) << "corrupted";
    CHECK(!second.load(copy) && !copy && !second.save(record));
    CHECK(fs::remove(path));
    CHECK(fs::remove(root));
}

int main(int argc, char** argv) try {
    if (argc > 1) {
        CHECK(argc == 5 && std::string_view(argv[1]) == "--test-handshake");
        handoff::Peer parent;
        CHECK(handoff::accept(parent, std::string(argv[2]) + " " + argv[3] + " " + argv[4]));
        CHECK(WaitForSingleObject(parent.signal.get(), 5000) == WAIT_OBJECT_0);
        return 0;
    }
    standard();
    refuse();
    transitions();
    retry();
    crash();
    asynchronous();
    const auto image = fs::absolute(argv[0]);
    journal(image);
    handoff::Peer child;
    CHECK(handoff::spawn(child, image.wstring(), L"--test-handshake"));
    CHECK(SetEvent(child.signal.get()) && WaitForSingleObject(child.process.get(), 5000) == WAIT_OBJECT_0);
    DWORD code = 1;
    CHECK(GetExitCodeProcess(child.process.get(), &code) && !code);
    std::cout << "PASS offline proxy ownership, recovery, DPAPI journal and test worker handshake\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
