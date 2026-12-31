#include <fc/hotspot_service.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>

namespace fc::hotspot {

struct Service::Impl {
    std::mutex mutex;
    std::condition_variable changed;
    Snapshot state;
    std::optional<Request> start;
    std::string discover_id;
    bool closing = false;
    std::thread worker;

    Impl(PlatformFactory factory, TunGuard guard, std::shared_ptr<ForwardGuard> forward)
        : worker([this, create = std::move(factory), ready = std::move(guard),
                  policy = std::move(forward)]() mutable {
            try {
                auto platform = create();
                if (!platform) return fail({Error::unavailable});
                Session session(platform->radio(), platform->sharing(), std::move(ready),
                                {}, std::move(policy));
                run(session);
            } catch (Status error) { fail(error); }
            catch (...) { fail({Error::internal}); }
        }) {}

    ~Impl() {
        {
            std::lock_guard lock(mutex);
            closing = true;
        }
        changed.notify_one();
        worker.join();
    }

    void fail(Status error) {
        std::lock_guard lock(mutex);
        state.worker = error;
        state.pending = Operation::none;
        ++state.revision;
        start.reset();
    }

    Status ready() const {
        if (!state.worker.ok()) return state.worker;
        if (state.pending != Operation::none || state.session.phase != Phase::idle)
            return {Error::busy};
        return {};
    }

    void enqueue(Operation op) {
        state.pending = op;
        ++state.revision;
        changed.notify_one();
    }

    void run(Session& session) {
        using namespace std::chrono_literals;
        const auto cancelled = [this] {
            std::lock_guard lock(mutex);
            return closing || state.pending == Operation::stopping;
        };
        std::unique_lock lock(mutex);
        while (!closing) {
            const auto wake = [this] { return closing || state.pending != Operation::none; };
            const auto& current = session.report();
            const bool retry_timeout = current.phase == Phase::cleanup_required &&
                                       current.cleanup.error == Error::timeout;
            if (current.phase == Phase::sharing || retry_timeout) changed.wait_for(lock, 1s, wake);
            else changed.wait(lock, wake);
            if (closing) break;

            const auto op = state.pending;
            auto request = std::exchange(start, std::nullopt);
            auto id = std::exchange(discover_id, {});
            // Both starting and a queued cancellation with a request enter
            // Session::start. Publish that fact before either can run or throw.
            if (request && !state.start_dispatched) {
                state.start_dispatched = true;
                ++state.revision;
            }
            lock.unlock();
            std::optional<Discovery> result;
            switch (op) {
            case Operation::discovering: result = session.discover(id); break;
            case Operation::starting: session.start(*request, cancelled); break;
            case Operation::stopping:
                if (request) session.start(*request, [] { return true; }); // Cancelled before dispatch.
                else session.stop();
                break;
            case Operation::none:
                if (retry_timeout) session.stop();
                else session.poll(cancelled);
                break;
            }
            request.reset();
            lock.lock();
            if (result) state.discovery = std::move(result);
            state.session = session.report();
            // Stop may have arrived during a slow system call. Keep it queued.
            if (state.pending == op) state.pending = Operation::none;
            ++state.revision;
        }
        lock.unlock();
        session.stop();
        // Let a pending WinRT mutation settle before destroying its owner. Never
        // interpret an OS timeout as proof that no change was made.
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (session.report().phase == Phase::cleanup_required &&
               session.report().cleanup.error == Error::timeout &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(100ms);
            session.stop();
        }
    }
};

Service::Service(PlatformFactory factory, TunGuard guard, std::shared_ptr<ForwardGuard> forward)
    : impl_(std::make_unique<Impl>(std::move(factory), std::move(guard), std::move(forward))) {}
Service::~Service() = default;

Status Service::request_discovery(std::string uplink) {
    if (!uplink.empty() && adapter_id(uplink).empty()) return {Error::invalid_input};
    std::lock_guard lock(impl_->mutex);
    if (auto status = impl_->ready(); !status.ok()) return status;
    impl_->discover_id = std::move(uplink);
    impl_->state.discovery.reset();
    impl_->enqueue(Operation::discovering);
    return {};
}

Status Service::request_start(Request request) {
    if (auto s = validate(request); !s.ok()) return s;
    std::lock_guard lock(impl_->mutex);
    if (auto status = impl_->ready(); !status.ok()) return status;
    impl_->state.discovery.reset();
    impl_->start = std::move(request);
    impl_->enqueue(Operation::starting);
    return {};
}

void Service::request_stop() {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->state.worker.ok()) return;
    if (impl_->state.pending == Operation::starting || impl_->state.session.phase != Phase::idle)
        impl_->enqueue(Operation::stopping);
}

Snapshot Service::snapshot() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->state;
}

} // namespace fc::hotspot
