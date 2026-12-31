#include "app_update.h"
#include "app_update_url.h"
#include "setup_image.h"
#include "update_detail.h"
#include "readback.h"
#include "i18n.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace fc {
namespace {
using namespace core::update;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr std::size_t max_metadata = 2 * 1024 * 1024;

// Only a newer stable release may supply Setup. The metadata must
// match the URL constructed here. Neither paths nor commands come from JSON.
Result<Release> check_release(Source& source, std::string_view repo, std::string_view current,
                              const Cancelled& cancelled) {
    auto reply = source.get(url::app_metadata_url(repo), max_metadata, 15s, cancelled, [](std::uint64_t) {});
    if (!reply.ok()) return {reply.status};
    if (reply.value.size() > max_metadata) return {{Error::too_large}};
    const auto doc = core::readback::parse(reply.value, max_metadata);
    auto* root = yyjson_doc_get_root(doc.get());
    if (!core::readback::object(root) || !core::readback::flag(root, "draft", false) ||
        !core::readback::flag(root, "prerelease", false)) return {{Error::invalid_release}};
    using core::readback::string;
    const auto tag = string(yyjson_obj_get(root, "tag_name"));
    if (!valid_version(tag)) return {{Error::invalid_release}};
    if (compare_versions(tag, current) <= 0) return {};

    auto* assets = yyjson_obj_get(root, "assets");
    if (!yyjson_is_arr(assets) || yyjson_arr_size(assets) > 100) return {{Error::invalid_release}};
    yyjson_val *asset, *candidate = nullptr;
    std::size_t index, count;
    yyjson_arr_foreach(assets, index, count, asset) {
        if (!core::readback::object(asset)) return {{Error::invalid_release}};
        if (string(yyjson_obj_get(asset, "name")) != url::app_asset) continue;
        if (candidate) return {{Error::invalid_release}};
        candidate = asset;
    }
    if (!candidate) return {{Error::no_asset}};
    Release release;
    release.version = tag;
    release.url = url::app_download_url(repo, tag);
    if (string(yyjson_obj_get(candidate, "state")) != "uploaded" ||
        string(yyjson_obj_get(candidate, "browser_download_url")) != release.url)
        return {{Error::invalid_release}};
    const auto size = yyjson_obj_get(candidate, "size");
    if (!yyjson_is_uint(size) || !yyjson_get_uint(size)) return {{Error::invalid_release}};
    if (yyjson_get_uint(size) > max_image) return {{Error::too_large}};
    release.size = static_cast<std::size_t>(yyjson_get_uint(size));
    const auto digest = string(yyjson_obj_get(candidate, "digest"));
    if (!digest.starts_with("sha256:") || !valid_sha256(digest.substr(7))) return {{Error::missing_digest}};
    release.digest = digest.substr(7);
    return {{}, std::move(release)};
}

using Package = std::shared_ptr<const AppPackage>;

Result<Package> download(Source& source, const Release& release, const Cancelled& cancelled,
                         const Progress& progress) {
    auto image = source.get(release.url, release.size, 10min, cancelled, progress);
    if (!image.ok()) return {image.status};
    if (cancelled()) return {{Error::cancelled}};
    if (image.value.size() != release.size) return {{Error::size_mismatch}};
    const auto hash = sha256(image.value);
    if (!hash.ok()) return {hash.status};
    if (hash.value != release.digest) return {{Error::hash_mismatch}};
    if (auto status = validate_setup_image(image.value, release.version); !status.ok()) return {status};
    if (cancelled()) return {{Error::cancelled}};
    return {{}, std::make_shared<const AppPackage>(release.version, release.digest, std::move(image.value))};
}

std::string error_detail(Status status) {
    switch (status.error) {
    case Error::http: return tf("appUpdate.http", status.native_code);
    case Error::transport: return tr("appUpdate.transport");
    case Error::timeout: return tr("appUpdate.timeout");
    case Error::redirect: return tr("appUpdate.redirect");
    case Error::invalid_release: return tr("appUpdate.invalid");
    case Error::no_asset: return tr("appUpdate.missing");
    case Error::missing_digest: return tr("appUpdate.digest");
    case Error::too_large: return tr("appUpdate.size");
    case Error::size_mismatch:
    case Error::hash_failed:
    case Error::hash_mismatch: return tr("appUpdate.verify");
    case Error::wrong_architecture:
    case Error::invalid_image: return tr("appUpdate.image");
    default: return tr("appUpdate.failed");
    }
}
} // namespace

struct AppUpdates::Impl {
    const std::string repo, current;
    const std::unique_ptr<Source> source;
    const bool configured;
    mutable std::mutex mutex;
    std::condition_variable wake;
    std::thread worker;
    std::atomic_bool cancel{false};
    std::atomic<std::uint64_t> received{0};
    bool stopped = false, automatic = false, background = false, busy = false, checked = false;
    bool recheck = false, no_release = false;
    std::uint64_t revision = 0;
    Clock::time_point next = Clock::time_point::max();
    Status status;
    Release release;
    Package staged;

    Impl(std::string repository, std::string current_tag, std::unique_ptr<Source> transport)
        : repo(std::move(repository)), current(std::move(current_tag)), source(std::move(transport)),
          configured(source && url::app_repository(repo) && valid_version(current)) {}

    // Called with mutex held. The worker is created lazily, never on a build
    // without a release repository or on startup with auto updates turned off.
    void begin(bool auto_started) {
        if (!worker.joinable()) {
            try { worker = std::thread([this] { run(); }); }
            catch (...) { status = {Error::internal}; ++revision; return; }
        }
        busy = true;
        background = auto_started;
        if (auto_started) release = {};
        cancel = false;
        received = 0;
        status = {};
        no_release = false;
        ++revision;
        wake.notify_one();
    }

    void run() {
        std::unique_lock lock(mutex);
        const Cancelled interrupted = [this] { return cancel.load(); };
        const Progress progress = [this](std::uint64_t bytes) { received = bytes; };
        while (!stopped) {
            if (!busy) {
                if (!automatic || staged) wake.wait(lock);
                else if (Clock::now() < next) wake.wait_until(lock, next);
                else begin(true);
                continue;
            }
            // Only this worker writes release during a job. Drop the lock
            // around I/O so the UI can read progress or request cancellation.
            Result<Release> probe;
            Result<Package> image;
            const bool checking = release.version.empty();
            lock.unlock();
            try {
                if (!cancel) {
                    if (checking) probe = check_release(*source, repo, current, interrupted);
                    else image = download(*source, release, interrupted, progress);
                }
            } catch (...) { probe.status = {Error::internal}; }
            lock.lock();
            if (cancel) status = {Error::cancelled};
            else if (!probe.ok()) {
                status = probe.status;
                // A missing /releases/latest is distinct from a vanished
                // setup asset, which remains an HTTP download error.
                no_release = checking && status.error == Error::http && status.native_code == 404;
            }
            else if (!image.ok()) status = image.status;
            else if (checking) {
                checked = true;
                release = std::move(probe.value);
                if (automatic && !release.version.empty()) {
                    background = true;
                    ++revision;
                    continue;
                }
            } else staged = std::move(image.value);
            // A failed transfer needs fresh metadata on retry. A manual
            // retry after cancellation can reuse the expected digest.
            if (!status.ok() && status.error != Error::cancelled) release = {};
            busy = false;
            next = recheck ? Clock::now() : Clock::now() + 24h;
            recheck = false;
            ++revision;
        }
        if (busy) {
            busy = false;
            status = {Error::cancelled};
            ++revision;
        }
    }
};

AppUpdates::AppUpdates(std::string repository, std::string current_tag, std::unique_ptr<Source> source)
    : impl_(std::make_unique<Impl>(std::move(repository), std::move(current_tag), std::move(source))) {}

AppUpdates::~AppUpdates() { stop(); }

void AppUpdates::configure(bool automatic) {
    auto& state = *impl_;
    std::lock_guard lock(state.mutex);
    if (!state.configured || state.stopped || state.automatic == automatic) return;
    state.automatic = automatic;
    ++state.revision;
    // Re-enabling while a cancelled request unwinds must not lose the check.
    state.recheck = automatic && state.busy && state.cancel;
    if (automatic && !state.busy && !state.staged) state.begin(true);
    if (!automatic && state.busy && state.background) state.cancel = true;
    state.wake.notify_one();
}

void AppUpdates::stop() {
    auto& state = *impl_;
    {
        std::lock_guard lock(state.mutex);
        if (state.stopped) return;
        state.stopped = true;
        state.cancel = true;
        state.wake.notify_one();
    }
    if (state.worker.joinable()) state.worker.join();
}

bool AppUpdates::request(std::uint64_t revision) {
    auto& state = *impl_;
    std::lock_guard lock(state.mutex);
    if (!state.configured || state.stopped || revision != state.revision || state.staged) return false;
    if (state.busy) {
        if (state.cancel.exchange(true)) return false;
        ++state.revision;
    } else state.begin(false);
    return true;
}

std::shared_ptr<const AppPackage> AppUpdates::package(std::uint64_t revision) const {
    std::lock_guard lock(impl_->mutex);
    return impl_->revision == revision ? impl_->staged : nullptr;
}

std::shared_ptr<const AppPackage> AppUpdates::package() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->staged;
}

AppUpdateView AppUpdates::view() const {
    const auto& state = *impl_;
    std::lock_guard lock(state.mutex);
    AppUpdateView v;
    v.configured = state.configured;
    v.automatic = state.automatic;
    v.revision = state.revision;
    v.latest = state.release.version;
    v.busy = state.busy;
    v.ready = bool(state.staged);
    v.available = !v.latest.empty() && !v.ready;
    v.cancelled = state.status.error == Error::cancelled;
    v.no_release = state.no_release;
    v.error = !state.status.ok() && !v.cancelled && !v.no_release;
    v.action = tr(v.busy ? "settings.cancel" : v.ready ? "appUpdate.install" :
                  v.available ? "appUpdate.download" : "settings.check");
    if (!v.configured) {
        v.summary = tr("appUpdate.disabled");
        v.detail = tr("appUpdate.disabledHint");
    } else if (v.busy && v.available) {
        const auto bytes = std::min<std::uint64_t>(state.received.load(), state.release.size);
        const auto percent = bytes * 100 / state.release.size;
        v.progress = static_cast<float>(percent) / 100.0f;
        v.summary = percent == 100 ? tr("appUpdate.verifying") : tf("appUpdate.downloading", percent);
    } else if (v.busy) v.summary = tr("settings.checking");
    else if (v.no_release) {
        v.summary = tr("appUpdate.noRelease");
        v.detail = tr("appUpdate.noReleaseHint");
    } else if (v.error) {
        v.summary = tr("appUpdate.failed");
        v.detail = error_detail(state.status);
    } else if (v.cancelled) v.summary = tr("appUpdate.cancelled");
    else if (v.ready) {
        v.progress = 1;
        v.summary = tr("appUpdate.ready");
        v.detail = tf("appUpdate.readyHint", v.latest);
    } else if (v.available) {
        v.summary = tr("appUpdate.available");
        v.detail = tf("appUpdate.availableHint", v.latest);
    } else v.summary = state.checked ? tr("appUpdate.current") : state.current;
    if (v.detail.empty()) v.detail = v.summary;
    return v;
}

} // namespace fc
