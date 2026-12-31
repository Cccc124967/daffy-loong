#pragma once

#include "speed.h"
#include <future>
#include <optional>
#include <string>
#include <string_view>

namespace fc {
namespace proxy_detail {
struct Settings {
#if defined(__APPLE__)
    // Network service UUID and a binary plist of only the managed proxy keys.
    std::string service, properties;
    bool operator==(const Settings&) const;
#else
    std::uint32_t flags = 0;
    std::wstring server, bypass, pac;
    bool operator==(const Settings&) const = default;
#endif
};
struct Record {
    Settings before;
    std::uint16_t port = 0;
    bool operator==(const Record&) const = default;
};
#if defined(__APPLE__)
bool available(const Settings&);
Settings applied(const Record&);
#endif

// The controller makes no system calls. Offline tests supply an in-memory
// implementation, including the listener, journal and recovery worker.
struct Platform {
    virtual ~Platform() = default;
    virtual std::optional<Settings> read() = 0;
    virtual bool write(const Settings&) = 0;
    virtual bool load(std::optional<Record>&) = 0;
    virtual bool save(const Record&) = 0;
    virtual bool clear() = 0;
    virtual bool watch(const SpeedRoute&) = 0;
    virtual bool watching() = 0;
    virtual bool owns(const SpeedRoute&, bool reloading) = 0;
#if defined(__APPLE__)
    // The three protocols may be changed independently after we take over.
    virtual bool restore_managed(const Record&, bool& changed) = 0;
#endif
};
} // namespace proxy_detail

// Single owner at a time. Empty result = success, otherwise a localized message key.
class SystemProxy {
public:
    explicit SystemProxy(proxy_detail::Platform& platform) : platform_(platform) {}
    SystemProxy(const SystemProxy&) = delete;
    SystemProxy& operator=(const SystemProxy&) = delete;
    std::string recover();
    std::string preflight();
    std::string enable(const SpeedRoute&);
    std::string disable();
    std::string poll(std::optional<SpeedRoute>, bool busy = false, bool hold = false);
    bool active() const { return route_.has_value(); }
    bool restoring() const { return retry_; }
private:
    std::string release(std::string result);
    std::string restore(std::string result);
    proxy_detail::Platform& platform_;
    std::optional<proxy_detail::Record> record_;
    std::optional<SpeedRoute> route_;
    bool retry_ = false;
};

// Home owns this mailbox on the UI thread. While busy, only its worker may
// touch the controller or platform, including active() and restoring().
class AsyncSystemProxy {
public:
    explicit AsyncSystemProxy(SystemProxy& proxy) : proxy_(proxy) {}
    AsyncSystemProxy(const AsyncSystemProxy&) = delete;
    AsyncSystemProxy& operator=(const AsyncSystemProxy&) = delete;
    bool begin_enable(SpeedRoute route);
    bool begin_disable();
    bool begin_recover();
    bool begin_watch(std::optional<SpeedRoute> route);
    bool busy() const { return job_.valid(); }
    std::optional<std::string> poll();
    void wait(); // shutdown only, drains a pending job before synchronous cleanup
private:
    enum class Action { enable, disable, recover, watch };
    bool begin(Action action, std::optional<SpeedRoute> route = {});
    SystemProxy& proxy_;
    std::future<std::string> job_;
};

SystemProxy& system_proxy();
bool run_proxy_recovery(std::string_view args);
#if defined(__APPLE__)
// Call before JMN creates windows. Returns -1 for ordinary application args.
int mac_proxy_helper(std::string_view argument);
#endif
} // namespace fc
