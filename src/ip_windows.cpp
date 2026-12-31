#include "ip_session.h"
#include "desktop_core.h"
#include "windows_http.h"

namespace fc::ip {
std::string read_key();

namespace {
namespace http = core::update::http;
using namespace std::chrono_literals;

// Pin a single transport for the whole report. Never inherit a bypass list,
// PAC DIRECT, credentials, cookies, redirects or automatic failover.
struct Path {
    std::optional<SpeedRoute> core;
    std::wstring proxy;
    bool operator==(const Path&) const = default;
};
Path current_path() {
    Path path;
    path.core = desktop_core().speed_route();
    if (path.core) {
        if (owns_speed_listener(*path.core))
            path.proxy = L"127.0.0.1:" + std::to_wstring(path.core->port);
        return path;
    }
    return {};
}

Response get(const Target& t, const Path& path, int timeout, http::Clock::time_point limit, std::stop_token stop) {
    if (stop.stop_requested() || path.proxy.empty() || path != current_path()) return {};
    constexpr wchar_t agent[] = L"daffy-loong/IP";
    const auto start = http::Clock::now();
    const core::update::Cancelled cancelled = [stop]{ return stop.stop_requested(); };
    const http::Budget budget{std::min(limit, start + std::chrono::milliseconds(timeout)), cancelled};
    if (auto status = budget.check(); !status.ok()) return {.timed_out = status.error == core::update::Error::timeout};
    std::wstring server = path.proxy;
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config{};
    config.lpszProxy = server.data();
    std::wstring headers = L"Cache-Control: no-store\r\n";
    static std::atomic<std::time_t> retry_at{};
    const bool extra = t.host == "api.ipapi.is";
    if (extra) {
        auto key = read_key();
        if (key.empty() && retry_at.load() > std::time(nullptr)) return {};
        if (!key.empty()) {
            headers += L"Authorization: Bearer ";
            headers.append(key.begin(), key.end());
            headers += L"\r\n";
            SecureZeroMemory(key.data(), key.size());
        }
    }
    http::Exchange hop;
    auto auth = desktop_core().proxy_auth(*path.core);
    const auto status = http::get(hop, config, budget, agent, {}, true, t.host, 443, t.path, headers.c_str(), false, auth);
    SecureZeroMemory(auth.data(), auth.size());
    SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
    if (!status.ok()) return {.timed_out = status.error == core::update::Error::timeout};
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(http::Clock::now() - start);
    Response response{int(hop.code), std::max(1, int(ms.count()))};
    if (extra && hop.code == 429) retry_at = (std::time(nullptr) / 86400 + 1) * 86400;
    if (t.headers_only || hop.code != 200) return response;
    auto data = http::read_body(hop.request.get(), *hop.state, 65536, budget, {});
    if (!data.ok()) return {};
    response.body = std::move(data.value);
    return response;
}

Result diagnose(const Request& job, std::stop_token stop) try {
    const auto path = current_path();
    if (path.proxy.empty() || job.route != path.core) return {{}, "ip.no_route"};
    const int timeout = std::clamp(job.timeout_ms, 1, 60000);
    const auto limit = http::Clock::now() + std::chrono::milliseconds(timeout * 2);
    auto result = measure(job, [&](const Target& target) {
        return get(target, path, timeout, limit, stop);
    }, stop);
    if (path != current_path()) return {{}, "ip.route_changed"};
    if (result.success && job.mode == Mode::exit) result.reading.policy = load_dns_policy();
    return result;
} catch (...) { return {{}, "ip.unavailable"}; }

// A new request supersedes the previous one. Keep the UI thread off the
// network and join all outstanding WinHTTP jobs before stopping our core.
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
