#pragma once
#include "lan_table.h"
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <thread>

namespace fc {

#ifdef __APPLE__
using LanText = std::string;
#else
using LanText = std::wstring;
#endif

struct LanNotice {
    LanText title, body;
};

// Observe established TCP connections matching the active source policy.
// A single address can own many simultaneous or short-lived connections.
class LanPresence {
    using Time = std::chrono::steady_clock::time_point;
    std::optional<LanListener> listener_;
    std::map<std::string, std::optional<Time>> missing_since_;
public:
    static constexpr std::chrono::seconds grace{15};
    bool listening() const { return listener_.has_value(); }
    bool listening(const LanListener& current) const { return listener_ == current; }
    std::optional<LanNotice> observe(const std::optional<LanSample>& sample, Time now,
                                     bool notify_join, bool notify_leave);
};

enum class Language;

// Sample off the rendering thread. A hidden Windows window needs a wakeup;
// macOS drains the latest sample from its existing tray timer.
class LanMonitor {
    using Current = std::optional<LanListener> (*)();
    Current current_;
    std::mutex mutex_;
    std::condition_variable_any wake_;
    std::optional<LanSample> latest_;
    bool pending_ = false, reset_ = false;
    LanPresence presence_;
    std::jthread worker_; // Joins before any state it accesses is destroyed.
public:
    LanMonitor(Current current, decltype(&read_lan_clients) read, std::function<bool()> signal = {});
    std::optional<LanNotice> take(bool join, bool leave) noexcept;
    std::string status(Language lang) const;
};

LanNotice preview_lan_notice(bool joined);

} // namespace fc
