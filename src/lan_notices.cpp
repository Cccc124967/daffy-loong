#include "lan_notices.h"
#include "i18n.h"
#include <format>

namespace fc {
namespace {
// Use one shell notification for a batch. Keep even full IPv6 addresses
// inside NOTIFYICONDATAW's body limit without cutting through an address.
template<class... Args>
LanText format_notice(std::string_view key, Args&&... args) {
#ifdef __APPLE__
    return tf(key, args...);
#else
    return std::vformat(trw(key), std::make_wformat_args(args...));
#endif
}

struct AddressGroup {
    std::size_t count = 0;
    LanText first;

    void add(const std::string& address) {
        if (++count == 1) first.assign(address.begin(), address.end());
    }
    LanText label() const {
        return count == 1 ? first : format_notice("settings.lan.batch", first, count);
    }
};

LanNotice describe(const AddressGroup& joined, const AddressGroup& left) {
    if (!left.count)
        return {format_notice("settings.lan.joinedTitle"), format_notice("settings.lan.joinedBody", joined.label())};
    if (!joined.count)
        return {format_notice("settings.lan.leftTitle"), format_notice("settings.lan.leftBody", left.label(), LanPresence::grace.count())};
    return {format_notice("settings.lan.changesTitle"), format_notice("settings.lan.changesBody", joined.label(), left.label())};
}
} // namespace

std::optional<LanNotice> LanPresence::observe(const std::optional<LanSample>& sample, Time now,
                                              bool notify_join, bool notify_leave) {
    // Losing the listener or a table read is not a mass disconnect. The first
    // usable snapshot after a restart, a read failure or an ACL change is silent.
    if (!sample) {
        listener_.reset();
        missing_since_.clear();
        return {};
    }
    const bool initial = listener_ != sample->listener;
    if (initial) {
        listener_ = sample->listener;
        missing_since_.clear();
    }

    AddressGroup joined, left;
    for (const auto& address : sample->clients) {
        auto [entry, is_new] = missing_since_.try_emplace(address);
        entry->second.reset();
        if (is_new && !initial && notify_join) joined.add(address);
    }
    for (auto it = missing_since_.begin(); it != missing_since_.end();) {
        auto& [address, since] = *it;
        if (!sample->clients.contains(address)) {
            if (!since) since = now;
            if (now - *since >= grace) {
                if (notify_leave) left.add(address);
                it = missing_since_.erase(it);
                continue;
            }
        }
        ++it;
    }
    if (!joined.count && !left.count) return {};
    return describe(joined, left);
}

LanMonitor::LanMonitor(Current current, decltype(&read_lan_clients) read, std::function<bool()> signal)
    : current_(current), worker_([this, read, signal = std::move(signal)](std::stop_token stop) {
        bool had_sample = false;
        while (!stop.stop_requested()) {
            std::optional<LanSample> sample;
            try {
                if (auto listener = current_()) sample = read(*listener);
            } catch (...) {}
            std::unique_lock lock(mutex_);
            // Send one reset when the listener disappears, not a wakeup
            // every second while LAN is off.
            if (sample || had_sample) {
                had_sample = sample.has_value();
                if (!sample) reset_ = true; // Preserve gaps even if the UI coalesces snapshots.
                latest_ = std::move(sample);
                if (!pending_) pending_ = !signal || signal();
            }
            wake_.wait_for(lock, stop, std::chrono::seconds(1), [] { return false; });
        }
    }) {}

std::optional<LanNotice> LanMonitor::take(bool join, bool leave) noexcept try {
    std::unique_lock lock(mutex_);
    if (!pending_) return {};
    pending_ = false;
    if (reset_) {
        presence_ = {};
        reset_ = false;
    }
    auto sample = std::move(latest_);
    lock.unlock();
    // Sampling and notification delivery can straddle a reload or a stop.
    if (sample && current_() != sample->listener) sample.reset();
    return presence_.observe(sample, std::chrono::steady_clock::now(), join, leave);
} catch (...) {
    presence_ = {};
    return {};
}

std::string LanMonitor::status(Language lang) const {
    const auto current = current_();
    if (!current) return tr(lang, "tray.enable_lan");
    return tf(lang, presence_.listening(*current) ? "tray.monitor" : "tray.wait", std::to_string(current->port));
}

LanNotice preview_lan_notice(bool joined) {
    return {format_notice(joined ? "settings.lan.testJoin" : "settings.lan.testLeave"),
            format_notice("settings.lan.testBody")};
}
} // namespace fc
