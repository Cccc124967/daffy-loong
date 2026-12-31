#include "core_updates.h"

#include <algorithm>
#include <ctime>
#include <format>
#include <utility>

namespace fc {
namespace {
namespace update = core::update;
using Error = update::Error;
using Phase = update::Phase;
using Op = update::Operation;

const char* error_key(Error error) {
    switch (error) {
    case Error::none: return "settings.update.none";
    case Error::invalid_options: return "settings.update.invalid_options";
    case Error::invalid_path: return "settings.update.invalid_path";
    case Error::busy: return "settings.update.busy";
    case Error::cancelled: return "settings.update.cancelled";
    case Error::timeout: return "settings.update.timeout";
    case Error::transport: return "settings.update.transport";
    case Error::http: return "settings.update.http";
    case Error::redirect: return "settings.update.redirect";
    case Error::too_large: return "settings.update.too_large";
    case Error::invalid_release: return "settings.update.invalid_release";
    case Error::no_asset: return "settings.update.no_asset";
    case Error::missing_digest: return "settings.update.missing_digest";
    case Error::size_mismatch: return "settings.update.size_mismatch";
    case Error::hash_mismatch: return "settings.update.hash_mismatch";
    case Error::hash_failed: return "settings.update.hash_failed";
    case Error::invalid_archive: return "settings.update.invalid_archive";
    case Error::invalid_image: return "settings.update.invalid_image";
    case Error::wrong_architecture: return "settings.update.wrong_architecture";
    case Error::storage: return "settings.update.storage";
    case Error::corrupt_install: return "settings.update.corrupt_install";
    case Error::conflict: return "settings.update.conflict";
    case Error::downgrade: return "settings.update.downgrade";
    case Error::no_previous: return "settings.update.no_previous";
    case Error::not_installed: return "settings.update.not_installed";
    case Error::internal: return "settings.update.internal";
    }
    return "settings.update.unknown";
}

std::string failure(update::Status status) {
    if (status.error == Error::transport && status.native_code == 12180)
        return tr("settings.core.proxy");
    std::string message = tr(error_key(status.error));
    if (status.native_code) message = tf("settings.core.native", message, status.error == Error::http ? "HTTP " : "", status.native_code);
    return message;
}

std::string activity(Phase phase) {
    switch (phase) {
    case Phase::inspecting: return tr("settings.core.inspecting");
    case Phase::checking: return tr("settings.core.checking");
    case Phase::downloading: return tr("settings.core.downloading");
    case Phase::verifying: return tr("settings.core.verifying");
    case Phase::installing: return tr("settings.core.installing");
    case Phase::rolling_back: return tr("settings.core.rollingBack");
    default: return "";
    }
}

std::string scheduled(const update::Snapshot& s) {
    if (!s.next_check) return {};
    const auto time = std::chrono::system_clock::to_time_t(*s.next_check);
    std::tm local{};
    if (localtime_s(&local, &time)) return {};
    return std::format("{:02}-{:02} {:02}:{:02}", local.tm_mon + 1, local.tm_mday, local.tm_hour, local.tm_min);
}

std::string result_text(const update::Snapshot& s, const CoreView& v) {
    if (s.last == Op::rollback) return tf("settings.core.switched", v.current);
    if (!v.downloaded.empty()) return tf("settings.core.verified", v.downloaded);
    if (s.last == Op::inspect)
        return v.current.empty() ? tr("settings.core.first") : tr("settings.core.localVerified");
    if (s.available) return tf("settings.core.downloadReady", v.latest);
    if (!v.current.empty() && v.latest == v.current) {
        if (s.last == Op::install) return tf("settings.core.installed", v.current);
        if (s.last == Op::automatic) return tf("settings.core.updated", v.current);
        return tr("settings.core.current");
    }
    if (!v.current.empty() && !v.latest.empty()) return tr("settings.core.newer");
    return tr("settings.core.checkHint");
}
} // namespace

void CoreUpdates::start(std::shared_ptr<update::Updater> updater, bool automatic) {
    stop();
    updater_ = std::move(updater);
    if (!updater_) return;
    // An automatic job verifies the local inventory first. It cannot perform
    // a first install and never requests metadata if there is no installation.
    local_ = automatic ? updater_->set_auto_update(true) : updater_->request_inspect();
}

void CoreUpdates::stop() {
    updater_.reset();
    local_ = {};
    cancelling_ = false;
}

void CoreUpdates::configure(bool enabled) {
    if (!updater_ || updater_->snapshot().automatic == enabled) return;
    local_ = updater_->set_auto_update(enabled);
}

bool CoreUpdates::request(CoreTask task) {
    if (!updater_) return false;
    const auto s = updater_->snapshot();
    if (task == CoreTask::cancel) {
        if (s.ready()) return false;
        const auto status = updater_->cancel();
        cancelling_ = status.ok();
        return status.ok();
    }
    if (!s.ready()) return false;
    cancelling_ = false;
    switch (task) {
    case CoreTask::inspect: local_ = updater_->request_inspect(); break;
    case CoreTask::check: local_ = updater_->request_check(); break;
    case CoreTask::download:
        if (!s.available || !s.downloaded.empty()) return false;
        local_ = updater_->request_download();
        break;
    case CoreTask::install:
        if (s.downloaded.empty()) return false;
        local_ = updater_->request_install(s.revision);
        break;
    case CoreTask::rollback:
        // The settings handler must persist the opt-out before submitting.
        if (s.automatic || !s.inventory.previous) return false;
        local_ = updater_->request_rollback(s.revision);
        break;
    default: return false;
    }
    return local_.ok();
}

CoreView CoreUpdates::view() const {
    CoreView v;
    if (!updater_) {
        v.busy = false;
        v.error = true;
        v.action = v.summary = v.installed = tr("settings.core.unavailable");
        v.detail = tr("settings.core.unavailableHint");
        return v;
    }
    const auto s = updater_->snapshot();
    v.revision = s.revision;
    v.busy = !s.ready();
    v.automatic = s.automatic;
    v.next_check = scheduled(s);
    v.latest = s.latest;
    v.downloaded = s.downloaded;
    v.available = s.available;
    if (s.inventory.current) v.current = s.inventory.current->version;
    if (s.inventory.previous) v.previous = s.inventory.previous->version;
    const auto status = local_.ok() ? s.result : local_;
    const bool invalid = status.error == Error::corrupt_install || status.error == Error::invalid_path ||
                         status.error == Error::storage || status.error == Error::invalid_options ||
                         status.error == Error::conflict || status.error == Error::busy;
    v.installed = !v.current.empty() ? v.current : invalid ? tr("settings.core.invalid") :
        s.phase == Phase::inspecting ? tr("settings.core.reading") : tr("settings.core.absent");
    v.summary = v.installed;
    if (v.busy) {
        const bool commit = s.phase == Phase::installing || s.phase == Phase::rolling_back;
        const bool cancelling = cancelling_ && !commit && s.pending != Op::automatic;
        v.cancellable = !commit && !cancelling;
        v.action = v.summary = cancelling ? tr("settings.core.cancelling") : activity(s.phase);
        v.detail = commit ? tr("settings.core.writing") : tr("settings.core.continue");
        if (s.total && (s.phase == Phase::downloading || s.phase == Phase::verifying)) {
            v.progress = std::clamp(float(s.received) / float(s.total), 0.f, 1.f);
            const auto percent = static_cast<int>(v.progress * 100);
            v.transfer = s.total < 1048576
                ? std::format("{} / {} B   {}%", s.received, s.total, percent)
                : std::format("{:.1f} / {:.1f} MiB   {}%", s.received / 1048576., s.total / 1048576., percent);
        }
        return v;
    }
    v.can_download = v.available && v.downloaded.empty() && !invalid;
    v.can_install = !v.downloaded.empty() && !invalid;
    v.can_rollback = !v.previous.empty() && !invalid;
    v.error = !status.ok() && status.error != Error::cancelled;
    switch (s.last) {
    case Op::check: v.completion_key = "notice.update_check"; break;
    case Op::download: v.completion_key = "notice.update_download"; break;
    case Op::install: v.completion_key = "notice.update_install"; break;
    case Op::rollback: v.completion_key = "notice.update_rollback"; break;
    default: break;
    }
    if (!v.completion_key.empty() && status.error == Error::cancelled) v.completion_key = "notice.update_cancel";
    if (v.error) {
        v.summary = v.action = tr("settings.core.failed");
        v.detail = failure(status);
    } else if (status.error == Error::cancelled) {
        v.action = tr("settings.core.cancelled");
        v.detail = tr("settings.core.preserved");
    } else {
        v.action = s.last == Op::rollback ? tr("settings.core.reverted") : v.can_install ? tr("settings.core.ready") :
            v.can_download ? tr("settings.core.available") : v.current.empty() ? tr("settings.core.missing") : tr("settings.core.present");
        if (v.available) v.summary = v.action;
        v.detail = result_text(s, v);
    }
    return v;
}

CoreUpdates& desktop_updates() {
    static CoreUpdates service;
    return service;
}

} // namespace fc
