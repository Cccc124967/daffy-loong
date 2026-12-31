#pragma once

#include <fc/core_platform.h>
#include <array>
#include <atomic>
#include <utility>

namespace fc::core::health {

using Clock = std::chrono::steady_clock;
struct Step {
    std::string_view name;
    std::int64_t start_us, end_us;
    unsigned depth;
};

struct Report {
    std::string_view phase;
    Error error = Error::internal;
    std::int64_t budget_us, elapsed_us;
    // Record on scope exit. Keep the end of long startup retry loops.
    std::array<Step, 256> steps;
    std::size_t count = 0, dropped = 0;
};

// Opt-in diagnostics only. The sink runs after the check on the manager
// thread. Step labels are static names, never paths, arguments or responses.
using Sink = void (*)(const Report&) noexcept;
namespace detail {
inline std::atomic<Sink> sink{nullptr};
inline std::int64_t micros(Clock::duration d) noexcept {
    return std::chrono::duration_cast<std::chrono::microseconds>(d).count();
}
struct Recording {
    Report report;
    Clock::time_point start;
    unsigned depth = 0;
};
// Metrics, logs and connection sampling can call the same platform helpers
// concurrently. Only the thread performing this check contributes spans.
inline thread_local Recording* active = nullptr;
}

inline void set_sink(Sink sink) noexcept { detail::sink.store(sink); }

class Span {
    detail::Recording* recording_ = detail::active;
    std::string_view name_;
    Clock::time_point start_;
public:
    explicit Span(std::string_view name) noexcept : name_(name) {
        if (recording_) {
            start_ = Clock::now();
            ++recording_->depth;
        }
    }
    Span(const Span&) = delete;
    Span& operator=(const Span&) = delete;
    ~Span() {
        if (!recording_) return;
        const auto end = Clock::now();
        auto& r = recording_->report;
        const auto index = r.count < r.steps.size() ? r.count++ : r.dropped++ % r.steps.size();
        r.steps[index] = {name_, detail::micros(start_ - recording_->start),
                          detail::micros(end - recording_->start), --recording_->depth};
    }
};

template<class F>
auto timed(std::string_view name, F&& f) {
    Span span(name);
    return f();
}

template<class F>
Status measure(std::string_view phase, Clock::time_point until, F&& check) {
    const auto sink = detail::sink.load();
    if (!sink) return check();
    detail::Recording recording;
    auto& r = recording.report;
    r.phase = phase;
    recording.start = Clock::now();
    r.budget_us = detail::micros(until - recording.start);
    const auto previous = std::exchange(detail::active, &recording);
    auto finish = [&] {
        r.elapsed_us = detail::micros(Clock::now() - recording.start);
        detail::active = previous;
        sink(r);
    };
    try {
        auto status = check();
        r.error = status.error;
        finish();
        return status;
    } catch (...) {
        finish();
        throw;
    }
}
}
