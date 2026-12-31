#include "update_detail.h"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace fc::core::update {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using Op = Operation;

bool committing(Phase phase) {
    return phase == Phase::installing || phase == Phase::rolling_back;
}

bool newer(std::string_view version, const Inventory& installed) {
    return !version.empty() && (!installed.current || compare_versions(version, installed.current->version) > 0);
}

struct Package {
    Release release;
    std::string image;
};
} // namespace

struct Updater::Impl {
    const Options options;
    Storage storage;
    std::unique_ptr<Source> source;
    std::mutex mutex;
    std::condition_variable wake;
    Snapshot state;
    bool closing = false;
    std::atomic_bool cancelled = false;
    std::optional<Clock::time_point> due;
    // Only the worker owns staged executable bytes. Readers see the version.
    std::optional<Package> staged;
    bool fetched = false;
    std::thread worker;

    Impl(Options opts, std::unique_ptr<Source> src)
        : options(std::move(opts)), storage(options.directory, options.architecture), source(std::move(src)) {
        if (!source) throw std::invalid_argument("Missing update source");
        worker = std::thread([this] { run(); });
    }
    ~Impl() {
        {
            std::lock_guard guard(mutex);
            closing = true;
            cancelled = true;
        }
        wake.notify_one();
        worker.join();
    }

    void schedule(std::chrono::minutes delay) {
        due = Clock::now() + delay;
        state.next_check = std::chrono::system_clock::now() + delay;
    }
    void disarm() {
        state.automatic = false;
        state.next_check.reset();
        due.reset();
    }
    void start(Op operation) {
        state.pending = operation;
        state.phase = Phase::inspecting;
        state.result = {};
        state.received = state.total = 0;
        fetched = false;
        ++state.revision;
        cancelled = false;
    }
    Status submit(Op operation, std::optional<std::uint64_t> revision = {}) {
        std::lock_guard guard(mutex);
        if (closing || !state.ready()) return {Error::busy};
        if (revision && (*revision != state.revision ||
            (operation == Op::install && state.downloaded.empty()) ||
            (operation == Op::rollback && !state.inventory.previous)))
            return {Error::conflict};
        start(operation);
        wake.notify_one();
        return {};
    }
    void phase(Phase value) {
        std::lock_guard guard(mutex);
        state.phase = value;
        ++state.revision;
    }
    // cancel() and the commit boundary are serialized. Once this succeeds
    // the transaction must finish before reporting its authoritative result.
    bool begin_commit(Phase value) {
        std::lock_guard guard(mutex);
        if (cancelled) return false;
        state.phase = value;
        ++state.revision;
        return true;
    }
    void publish(const Inventory& inventory) {
        if (staged && !newer(staged->release.version, inventory)) staged.reset();
        std::lock_guard guard(mutex);
        state.inventory = inventory;
        state.downloaded = staged ? staged->release.version : "";
        state.available = newer(state.latest, inventory);
        ++state.revision;
    }
    void reconcile(const Result<Inventory>& disk) {
        if (disk.ok()) {
            publish(disk.value);
            return;
        }
        // Never keep selecting an unverified path after a concurrent change.
        staged.reset();
        std::lock_guard guard(mutex);
        state.inventory = {};
        state.downloaded.clear();
        state.available = false;
        ++state.revision;
    }
    Status failed_commit(Status error) {
        staged.reset();
        reconcile(storage.read());
        return error;
    }
    Status fetch(const Release& release) {
        phase(Phase::downloading);
        const auto end = Clock::now() + options.download_timeout;
        auto file = source->get(release.url, release.size, options.download_timeout,
            [this] { return cancelled.load(); }, [this](std::uint64_t received) {
                std::lock_guard guard(mutex);
                if (state.received < received && received <= state.total) {
                    state.received = received;
                    ++state.revision;
                }
            });
        if (cancelled) return {Error::cancelled};
        if (!file.ok()) return file.status;
        if (Clock::now() >= end) return {Error::timeout};
        if (file.value.size() != release.size) return {Error::size_mismatch};
        phase(Phase::verifying);
        const auto hash = sha256(file.value);
        if (!hash.ok()) return hash.status;
        if (hash.value != release.digest) return {Error::hash_mismatch};
        if (cancelled) return {Error::cancelled};
        auto image = extract_image(file.value, release.filename, options.architecture);
        if (!image.ok()) return image.status;
        {
            std::lock_guard guard(mutex);
            if (cancelled) return {Error::cancelled};
            staged.emplace(Package{release, std::move(image.value)});
            fetched = true;
            state.received = release.size;
        }
        return {};
    }

    Status execute(Op job) {
        if (options.directory.empty() ||
            (options.architecture != Architecture::amd64 && options.architecture != Architecture::arm64) ||
            options.metadata_timeout < 100ms || options.metadata_timeout > 2min ||
            options.download_timeout < 100ms || options.download_timeout > 30min)
            return {Error::invalid_options};
        if (cancelled) return {Error::cancelled};
        const auto disk = storage.read();
        // A pending manual install or rollback refers to the pair of versions
        // presented to the user. Reconciliation can discard a staged package,
        // which must never silently turn that request into a fresh download.
        if (disk.ok() && (job == Op::rollback || (job == Op::install && staged))) {
            bool changed;
            {
                std::lock_guard guard(mutex);
                changed = (staged || state.inventory.previous) && disk.value != state.inventory;
            }
            if (changed) {
                staged.reset();
                reconcile(disk);
                return {Error::conflict};
            }
        }
        reconcile(disk);
        if (!disk.ok()) return disk.status;
        if (cancelled) return {Error::cancelled};
        if (job == Op::inspect) return {};
        if (job == Op::rollback) {
            if (!disk.value.previous) return {Error::no_previous};
            if (!begin_commit(Phase::rolling_back)) return {Error::cancelled};
            const auto restored = storage.rollback(disk.value);
            if (!restored.ok()) return failed_commit(restored.status);
            staged.reset();
            {
                std::lock_guard guard(mutex);
                disarm(); // Never undo an explicit rollback on the next timer tick.
            }
            publish(restored.value);
            return {};
        }
        if (job == Op::automatic && !disk.value.current) return {Error::not_installed};
        if (job != Op::install || !staged) {
            phase(Phase::checking);
            auto release = latest_release(*source, options, [this] { return cancelled.load(); });
            if (cancelled) return {Error::cancelled};
            if (!release.ok()) return release.status;
            const auto& latest = release.value;
            if (staged && staged->release != latest) staged.reset();
            const bool available = newer(latest.version, disk.value);
            {
                std::lock_guard guard(mutex);
                state.latest = latest.version;
                state.asset = latest.name;
                state.total = latest.size;
                state.downloaded = staged ? latest.version : "";
                state.available = available;
                ++state.revision;
            }
            if (job == Op::check) return {};
            if (!available) {
                if (disk.value.current && compare_versions(latest.version, disk.value.current->version) < 0)
                    return {Error::downgrade};
                return {};
            }
            if (!staged) {
                if (auto result = fetch(latest); !result.ok()) return result;
            }
            if (job == Op::download) return {};
        }
        if (!staged || !newer(staged->release.version, disk.value)) return {Error::conflict};
        if (!begin_commit(Phase::installing)) return {Error::cancelled};
        auto result = storage.install(disk.value, staged->release.version, staged->image);
        if (!result.ok()) return failed_commit(result.status);
        staged.reset();
        publish(result.value);
        return {};
    }

    void run() {
        std::unique_lock guard(mutex);
        while (!closing) {
            if (state.ready()) {
                if (!due) wake.wait(guard);
                else if (Clock::now() < *due) {
                    const auto deadline = *due;
                    wake.wait_until(guard, deadline);
                } else {
                    due.reset();
                    state.next_check.reset();
                    start(Op::automatic);
                }
                continue;
            }
            const auto job = state.pending;
            guard.unlock();
            Status result;
            try { result = execute(job); }
            catch (...) { result = {Error::internal}; }
            guard.lock();
            if (cancelled && result.ok() && !committing(state.phase)) result = {Error::cancelled};
            if (fetched && !result.ok()) staged.reset();
            state.downloaded = staged ? staged->release.version : "";
            if (job == Op::automatic && state.automatic && !due) schedule(state.interval);
            state.result = result;
            state.last = job;
            state.pending = Op::none;
            state.phase = Phase::idle;
            ++state.revision;
        }
    }
};

Updater::Updater(Options options, std::unique_ptr<Source> source)
    : impl_(std::make_unique<Impl>(std::move(options), std::move(source))) {}
Updater::~Updater() = default;
Status Updater::request_inspect() { return impl_->submit(Op::inspect); }
Status Updater::request_check() { return impl_->submit(Op::check); }
Status Updater::request_download() { return impl_->submit(Op::download); }
Status Updater::request_install(std::optional<std::uint64_t> revision) {
    return impl_->submit(Op::install, revision);
}
Status Updater::request_rollback(std::optional<std::uint64_t> revision) {
    return impl_->submit(Op::rollback, revision);
}
Status Updater::cancel() {
    auto& x = *impl_;
    std::lock_guard guard(x.mutex);
    if (committing(x.state.phase)) return {Error::busy};
    if (!x.state.ready()) x.cancelled = true;
    return {};
}
Status Updater::set_auto_update(bool enabled, std::chrono::minutes interval, bool check_now) {
    if (enabled && (interval < 1h || interval > 24h * 30)) return {Error::invalid_options};
    auto& x = *impl_;
    std::lock_guard guard(x.mutex);
    if (enabled) {
        x.state.automatic = true;
        x.state.interval = interval;
        if (check_now && x.state.ready()) {
            x.due.reset();
            x.state.next_check.reset();
            x.start(Op::automatic);
        } else x.schedule(check_now ? 0min : interval);
    } else {
        x.disarm();
        if (x.state.pending == Op::automatic && !committing(x.state.phase)) x.cancelled = true;
    }
    ++x.state.revision;
    x.wake.notify_one();
    return {};
}
Snapshot Updater::snapshot() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->state;
}
Result<Installed> Updater::selected() const {
    std::lock_guard guard(impl_->mutex);
    const auto& current = impl_->state.inventory.current;
    if (!current) return {{Error::not_installed}};
    return {{}, *current};
}

const char* describe(Error e) noexcept {
    switch (e) {
    case Error::none: return "完成";
    case Error::invalid_options: return "更新选项无效";
    case Error::invalid_path: return "请选择可信的本地内核目录";
    case Error::busy: return "正在处理另一项内核操作";
    case Error::cancelled: return "已取消更新";
    case Error::timeout: return "更新请求超时";
    case Error::transport: return "无法连接官方发布服务";
    case Error::http: return "发布服务返回异常状态";
    case Error::redirect: return "已拒绝不可信的下载跳转";
    case Error::too_large: return "发布信息或文件超过大小限制";
    case Error::invalid_release: return "官方发布信息不完整或无效";
    case Error::no_asset: return "没有适合此架构的正式版";
    case Error::missing_digest: return "缺少有效的 SHA-256 摘要";
    case Error::size_mismatch: return "下载大小与发布信息不一致";
    case Error::hash_mismatch: return "下载文件校验失败";
    case Error::hash_failed: return "无法校验文件";
    case Error::invalid_archive: return "压缩包内容不符合要求";
    case Error::invalid_image: return "内核可执行文件格式无效";
    case Error::wrong_architecture: return "内核架构不匹配";
    case Error::storage: return "内核目录读写失败";
    case Error::corrupt_install: return "已安装的内核或清单校验失败";
    case Error::conflict: return "安装状态已变化，请重新检查";
    case Error::downgrade: return "拒绝自动降级";
    case Error::no_previous: return "没有可回退的版本";
    case Error::not_installed: return "请先安装或读取本地内核";
    case Error::internal: return "更新后台异常";
    }
    return "未知更新错误";
}

} // namespace fc::core::update
