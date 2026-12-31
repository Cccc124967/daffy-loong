#include "speed.h"

namespace fc {

SpeedQueue::SpeedQueue(Probe probe) : probe_(std::move(probe)) {
    for (int i = 0; i < 4; ++i)
        workers_.emplace_back([this](std::stop_token stop) { run(stop); });
}

SpeedQueue::~SpeedQueue() {
    for (auto& worker : workers_) worker.request_stop();
    // workers_ joins before any other member is destroyed.
}

SpeedTicket SpeedQueue::submit(SpeedTarget target) {
    auto ticket = std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    {
        std::lock_guard lock(mutex_);
        jobs_.push_back({std::move(target), ticket});
    }
    ready_.notify_one();
    return ticket;
}

void SpeedQueue::run(std::stop_token stop) {
    for (;;) {
        std::unique_lock lock(mutex_);
        ready_.wait(lock, stop, [&] { return !jobs_.empty(); });
        if (stop.stop_requested()) return;
        auto work = std::move(jobs_.front());
        jobs_.pop_front();
        lock.unlock();
        auto owner = work.ticket.lock();
        if (!owner) continue;
        auto cancel = owner->cancellation();
        owner.reset();
        std::stop_callback shutdown(stop, [&] { cancel.request_stop(); });
        if (cancel.stop_requested()) continue;
        SpeedResult result = work.target.local_failure();
        try { result = probe_(work.target, cancel.get_token()); }
        catch (...) { /* No platform exceptions or endpoint details cross into UI. */ }
        if (auto ticket = work.ticket.lock()) ticket->store(result);
    }
}

} // namespace fc
