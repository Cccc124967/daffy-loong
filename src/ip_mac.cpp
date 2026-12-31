#include "ip_session.h"
#include "desktop_core.h"
#include "mac_probe.h"

namespace fc::ip {
std::string read_key();

namespace {
Result diagnose(const Request& job, std::stop_token stop) try {
    if (!job.route || !owns_speed_listener(*job.route)) return {{}, "ip.no_route"};
    using namespace std::chrono;
    const auto timeout = milliseconds(std::clamp(job.timeout_ms, 1, 60000));
    const auto deadline = steady_clock::now() + timeout * 2;
    static std::atomic<std::time_t> retry_at{};
    auto result = measure(job, [&](const Target& target) -> Response {
        if (stop.stop_requested()) return {};
        if (steady_clock::now() >= deadline) return {.timed_out = true};
        std::string key;
        const bool extra = target.host == "api.ipapi.is";
        if (extra) {
            key = read_key();
            if (key.empty() && retry_at.load() > std::time(nullptr)) return {};
        }
        auto remaining = std::min(timeout, ceil<milliseconds>(deadline - steady_clock::now()));
        auto method = target.headers_only ? mac_probe::Method::status_only : mac_probe::Method::get;
        auto reply = mac_probe::request(*job.route, target.host, target.path, method,
                                        remaining.count(), stop, std::move(key));
        if (extra && reply.code == 429) retry_at = (std::time(nullptr) / 86400 + 1) * 86400;
        return {int(reply.code), reply.ms, std::move(reply.body), reply.timed_out};
    }, stop);
    if (!owns_speed_listener(*job.route)) return {{}, "ip.route_changed"};
    if (result.success && job.mode == Mode::exit) result.reading.policy = load_dns_policy();
    return result;
} catch (...) { return {{}, "ip.unavailable"}; }

// Only the newest request matters. Join this worker before core shutdown,
// including all asynchronous service probes issued by measure().
class Worker {
    struct Job {
        Request request;
        std::weak_ptr<Mailbox> mailbox;
        std::stop_source cancel;
    };
    std::mutex mutex;
    std::condition_variable_any wake;
    std::optional<Job> queued;
    std::stop_source active;
    std::jthread thread;
public:
    Worker() : thread([this](std::stop_token stop) {
        while (!stop.stop_requested()) {
            std::unique_lock lock(mutex);
            if (!wake.wait(lock, stop, [&]{ return queued.has_value(); })) break;
            auto job = std::move(*queued);
            queued.reset();
            active = job.cancel;
            lock.unlock();
            auto result = diagnose(job.request, job.cancel.get_token());
            if (auto mailbox = job.mailbox.lock(); mailbox && !job.cancel.stop_requested()) {
                std::lock_guard guard(mailbox->lock);
                mailbox->result = std::move(result);
            }
        }
    }) {}
    Ticket submit(Request request) {
        auto ticket = std::make_shared<Mailbox>();
        std::lock_guard guard(mutex);
        active.request_stop();
        queued = Job{std::move(request), ticket, ticket->cancel};
        wake.notify_one();
        return ticket;
    }
    ~Worker() {
        thread.request_stop();
        std::lock_guard guard(mutex);
        active.request_stop();
        queued.reset();
    }
};

std::unique_ptr<Worker>& worker() {
    static std::unique_ptr<Worker> instance;
    return instance;
}
} // namespace

Ticket start(Request job) {
    auto& runner = worker();
    if (!runner) runner = std::make_unique<Worker>();
    return runner->submit(std::move(job));
}
void stop() { worker().reset(); }
} // namespace fc::ip
