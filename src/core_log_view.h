#pragma once

#include <fc/core_logs.h>
#include "log_settings.h"

namespace fc {

inline LogLevel core_log_level(core::LogMessage::Level level) {
    using Level = core::LogMessage::Level;
    switch (level) {
        case Level::debug: return LogLevel::debug;
        case Level::warning: return LogLevel::warning;
        case Level::error: return LogLevel::error;
        case Level::info: return LogLevel::info;
    }
    return LogLevel::info;
}

// Run only on the application thread. The desktop log settings, source
// filters and disk sink are shared with ordinary application events.
inline bool append_core_logs(Logbook& book, std::deque<core::LogMessage> batch) {
    static_assert(core::LogInbox::capacity <= Logbook::capacity);
    const auto before = book.serial;
    for (auto& item : batch) {
        const auto level = core_log_level(item.level);
        if (item.text.empty())
            book.append(level, "内核", tr(Language::zh, "logs.withheld"), tr(Language::en, "logs.withheld"), item.received);
        else book.append(level, "内核", std::move(item.text), {}, item.received);
    }
    if (book.serial == before) return false;
    if (book.record) book.record(book.rows, std::min<std::size_t>(book.rows.size(), book.serial - before));
    return true;
}

inline void flush_core_logs(core::LogInbox& inbox) {
    auto book = make_desktop_logbook();
    append_core_logs(book, inbox.take());
}

} // namespace fc
