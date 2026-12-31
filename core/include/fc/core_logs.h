#pragma once

#include <chrono>
#include <deque>
#include <mutex>
#include <string>
#include <utility>

namespace fc::core {

struct LogMessage {
    enum class Level { info, warning, error, debug };
    Level level;
    std::string text; // Empty means a sensitive payload was withheld.
    std::chrono::system_clock::time_point received = std::chrono::system_clock::now();
};

// One reader per child. The UI takes each sanitized record exactly once, even
// when it is paused or several controller snapshots are published in a frame.
class LogInbox {
    std::mutex mutex_;
    std::deque<LogMessage> rows_;
public:
    static constexpr std::size_t capacity = 500;
    void push(LogMessage message) {
        std::lock_guard lock(mutex_);
        if (rows_.size() == capacity) rows_.pop_front();
        rows_.push_back(std::move(message));
    }
    std::deque<LogMessage> take() {
        std::deque<LogMessage> batch;
        std::lock_guard lock(mutex_);
        batch.swap(rows_);
        return batch;
    }
    void clear() {
        std::lock_guard lock(mutex_);
        rows_.clear();
    }
};

} // namespace fc::core
