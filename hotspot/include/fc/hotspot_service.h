#pragma once

#include <fc/hotspot.h>
#include <memory>

namespace fc::hotspot {

// Constructed, accessed and destroyed on the service worker.
struct Platform {
    virtual ~Platform() = default;
    virtual Radio& radio() = 0;
    virtual Sharing& sharing() = 0;
};
using PlatformFactory = std::function<std::unique_ptr<Platform>()>;

enum class Operation { none, discovering, starting, stopping };
struct Snapshot {
    std::uint64_t revision = 0;
    Operation pending = Operation::none;
    Report session;
    std::optional<Discovery> discovery;
    Status worker; // A platform initialization failure disables all requests.
    // Sticky for this Service. False only proves no dispatch YET while a
    // request is pending. A failed worker cannot dispatch any later request.
    bool start_dispatched = false;
};

// A single serialized worker. Requests enqueue only, snapshot() never performs I/O.
// guard runs on the worker and must not touch UI objects or wait for the UI thread.
class Service final {
public:
    Service(PlatformFactory, TunGuard, std::shared_ptr<ForwardGuard> = {});
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    Status request_discovery(std::string uplink = {});
    Status request_start(Request);
    void request_stop(); // Also cancels queued or in-progress activation.
    Snapshot snapshot() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#ifdef _WIN32
// Provided only by fc::hotspot_windows. Construction never inspects or changes
// live networking. All queries and mutations require explicit requests.
std::unique_ptr<Service> make_windows_service(TunGuard guard, std::shared_ptr<ForwardGuard> = {});
#endif

} // namespace fc::hotspot
