#ifdef _WIN32
#include <winsock2.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include "proxy_measure_detail.h"
#include "core_updates.h"
#include "local_ini.h"
#include <filesystem>

namespace fc {
#ifdef __APPLE__
namespace core { std::unique_ptr<Platform> make_mac_platform(); }
std::shared_ptr<const core::update::Catalog> measurement_catalog();
#else
static auto measurement_catalog() { return desktop_updates().catalog(); }
#endif

namespace measurement {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

std::uint16_t loopback_port() {
#ifdef _WIN32
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) return 0;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    int size = sizeof(sockaddr_in);
    const auto fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return 0;
#else
    socklen_t size = sizeof(sockaddr_in);
    const auto fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return 0;
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto* sa = reinterpret_cast<sockaddr*>(&addr);
    const bool available = !::bind(fd, sa, size) && !getsockname(fd, sa, &size);
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
    // Port allocation is advisory. Both native Platforms verify the listening
    // PID before sending any controller token to a loopback address.
    return available ? ntohs(addr.sin_port) : 0;
}

struct Session {
#ifdef _WIN32
    std::unique_ptr<core::Platform> platform = core::make_windows_platform();
#else
    std::unique_ptr<core::Platform> platform = core::make_mac_platform();
#endif
    ~Session() { if (platform) platform->stop(1500ms); }
};

struct Batch {
    std::shared_ptr<const core::update::Catalog> catalog;
    std::shared_ptr<const RouteResolver> resolve;
    int timeout_ms;
    std::vector<Request> requests;

    using Rows = std::span<const Request>;
    static void finish(Rows rows, SpeedStatus status) {
        for (const auto& row : rows) row.finish({status});
    }

    // Return false only when one malformed adapter could have invalidated
    // the batch. Split that batch instead of reporting all peers as broken.
    bool attempt(const core::update::Installed& image, const std::wstring& home,
                 Rows rows, std::stop_token stop) const {
        Session session;
        auto& host = *session.platform;
        auto secret = host.secret();
        const auto port = loopback_port();
        if (!port || !secret.ok()) {
            finish(rows, SpeedStatus::offline);
            return true;
        }
        const Plan plan(rows);
        auto payload = plan.payload(*resolve, port, secret.value);
        if (payload.empty()) return false;
        auto pin = host.pin_image(image.path, image.sha256, 4s);
        if (!pin.ok() || !host.prepare_home(home).ok()) {
            finish(rows, SpeedStatus::offline);
            return true;
        }
        if (stop.stop_requested()) return true;
        const auto started = host.start({image.path, home, std::move(payload), port,
                                        secret.value, false, {}, image.sha256}, 4s);
        if (!started.ok()) {
            finish(rows, SpeedStatus::offline);
            return true;
        }
        const auto end = Clock::now() + 4s;
        for (;;) {
            if (stop.stop_requested()) return true;
            const auto process = host.poll();
            if (process.ok() && !process.value.running) return false;
            if (!process.ok() || Clock::now() >= end) {
                finish(rows, SpeedStatus::offline);
                return true;
            }
            const auto version = host.get("/version", 300ms);
            std::string value;
            if (version.ok() && core::readback::version(version.value, value).ok()) break;
            std::this_thread::sleep_for(35ms);
        }
        for (size_t i = 0; i < rows.size(); ++i) {
            if (stop.stop_requested()) return true;
            auto ticket = rows[i].ticket.lock();
            if (!ticket) continue;
            auto cancel = ticket->cancellation();
            ticket.reset();
            std::stop_callback shutdown(stop, [&] { cancel.request_stop(); });
            if (cancel.stop_requested()) continue;
            const auto limit = std::chrono::milliseconds(timeout_ms);
            const auto deadline = Clock::now() + limit;
            const auto reply = host.get_probe(plan.url(i, timeout_ms), limit + 350ms, cancel.get_token());
            rows[i].finish(outcome(reply, timeout_ms, Clock::now() >= deadline));
        }
        return true;
    }
    void run(const core::update::Installed& image, const std::wstring& home,
             Rows rows, std::stop_token stop) const {
        if (stop.stop_requested() ||
            std::ranges::all_of(rows, [](const Request& r){ return r.ticket.expired(); })) return;
        if (attempt(image, home, rows, stop)) return;
        if (rows.size() < 2) return finish(rows, SpeedStatus::unsupported);
        run(image, home, rows.first(rows.size() / 2), stop);
        run(image, home, rows.subspan(rows.size() / 2), stop);
    }
};

class Queue {
    std::mutex mutex_;
    std::condition_variable_any ready_;
    std::deque<Batch> batches_;
    std::vector<std::jthread> workers_;

    void work(int slot, std::stop_token stop) {
        for (;;) {
            std::unique_lock lock(mutex_);
            ready_.wait(lock, stop, [this] { return !batches_.empty(); });
            if (stop.stop_requested()) return;
            auto batch = std::move(batches_.front());
            batches_.pop_front();
            lock.unlock();
            try {
                if (batch.catalog) {
                    const auto image = batch.catalog->selected();
                    if (image.ok()) {
                        const auto base = ini::path(ini::File::ui).parent_path();
                        if (base.is_absolute()) {
                            const auto home = base / ("mihomo-test-" + std::to_string(slot));
                            batch.run(image.value, home.wstring(), batch.requests, stop);
                            continue;
                        }
                    }
                }
            } catch (...) {
                // Never expose the configuration or controller response.
            }
            Batch::finish(batch.requests, SpeedStatus::offline);
        }
    }
public:
    Queue() {
        // One private process per worker. Platform::get is serialized, and
        // a probe can never reload the running desktop or privileged core.
        for (int i = 0; i < 2; ++i)
            workers_.emplace_back([this,i](std::stop_token stop) { work(i, stop); });
    }
    ~Queue() { for (auto& worker : workers_) worker.request_stop(); }

    Samples schedule(const Paths& paths, int timeout_ms, std::shared_ptr<const core::update::Catalog> catalog) {
        Samples samples;
        auto resolve = std::make_shared<const RouteResolver>(snapshot_routes());
        const auto n = std::clamp<size_t>((paths.size() + 1) / 2, 4, 64);
        Batch batch{catalog, resolve, timeout_ms, {}};
        auto publish = [&] {
            if (batch.requests.empty()) return;
            std::lock_guard lock(mutex_);
            std::erase_if(batches_, [](const Batch& item) {
                return std::ranges::all_of(item.requests, [](const Request& r) { return r.ticket.expired(); });
            });
            batches_.push_back(std::move(batch));
            batch = {catalog, resolve, timeout_ms, {}};
            ready_.notify_one();
        };
        std::map<std::vector<std::string>, SpeedTicket> unique;
        for (const auto& [id, path] : paths) {
            auto& sample = samples[id];
            sample.timeout_ms = timeout_ms;
            // Even immediate errors go through the mailbox so the UI can
            // finish the same way as any other asynchronous batch.
            sample.result = {SpeedStatus::pending};
            auto [it, inserted] = unique.try_emplace(path);
            if (inserted) it->second = std::make_shared<SpeedMailbox>(sample.result);
            sample.ticket = it->second;
            if (!inserted) continue;
            if (timeout_ms <= 0 || timeout_ms > 60000 || path.empty())
                sample.ticket->store({SpeedStatus::unsupported});
            else {
                batch.requests.push_back({path, sample.ticket});
                if (batch.requests.size() == n) publish();
            }
        }
        publish();
        return samples;
    }
};
} // namespace

Samples submit(const Paths& paths, int timeout_ms) {
    auto catalog = measurement_catalog();
    static Queue queue;
    return queue.schedule(paths, timeout_ms, std::move(catalog));
}

} // namespace measurement
} // namespace fc
