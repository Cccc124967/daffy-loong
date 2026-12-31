#include "windows_http.h"
#include "update_detail.h"
#include "app_update_url.h"

namespace fc::core::update {
namespace {
using namespace http;
constexpr wchar_t agent[] = L"daffy-loong-CoreUpdater/1.0";

class WindowsSource final : public Source {
    const std::string repository_; // Empty only for the original mihomo source.
public:
    explicit WindowsSource(std::string repository = {}) : repository_(std::move(repository)) {}

    Bytes get(std::string_view address, std::size_t limit, Millis timeout,
              const Cancelled& cancelled, const Progress& progress) override {
        auto target = repository_.empty() ? url::initial(address) : url::app_initial(address, repository_);
        const auto cap = repository_.empty() ? max_archive : max_image;
        if (!target || !limit || limit > cap) return {{Error::invalid_options}, {}};
        if (timeout <= 0ms) return {{Error::timeout}, {}};
        const auto start = Clock::now();
        const Budget budget{start + std::min(timeout, std::chrono::duration_cast<Millis>(
            Clock::time_point::max() - start)), cancelled};
        if (auto s = budget.check(); !s.ok()) return {s, {}};
        UserProxy user;
        if (!WinHttpGetIEProxyConfigForCurrentUser(&user.value)) return {failure(), {}};
        std::string location;
        for (unsigned hops = 0; ; ++hops) {
            const auto headers = target->kind == url::Kind::metadata
                ? L"Accept: application/vnd.github+json\r\nAccept-Encoding: identity\r\n"
                : L"Accept: application/octet-stream\r\nAccept-Encoding: identity\r\n";
            Exchange hop;
            const auto result = http::get(hop, user.value, budget, agent,
                hops ? std::string_view(location) : address, true, target->host,
                INTERNET_DEFAULT_HTTPS_PORT, target->path, headers);
            if (!result.ok()) return {result, {}};
            const auto code = hop.code;
            const auto handle = hop.request.get();
            if (code == 200) return read_body(handle, *hop.state, limit, budget, progress);
            if (code != 301 && code != 302 && code != 303 && code != 307 && code != 308)
                return {{Error::http, code}, {}};
            auto next = header(handle, WINHTTP_QUERY_LOCATION);
            if (!next.ok() || !next.value) return {{Error::redirect, code}, {}};
            const auto kind = target->kind;
            location = std::move(*next.value);
            target = url::follow(kind, hops, location);
            if (!target) return {{Error::redirect, code}, {}};
        }
    }
};

} // namespace

std::unique_ptr<Source> make_windows_source() { return std::make_unique<WindowsSource>(); }

std::unique_ptr<Source> make_windows_app_source(std::string_view repository) {
    if (!url::app_repository(repository)) return {};
    return std::make_unique<WindowsSource>(std::string(repository));
}

std::shared_ptr<Updater> make_windows_updater(Options options) {
    return std::make_shared<Updater>(std::move(options), make_windows_source());
}

} // namespace fc::core::update
