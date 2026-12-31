#pragma once

#include <fc/strict.h>
#include <fc/core_conflicts.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace fc::core {

enum class Error {
    none, invalid_options, invalid_path, invalid_profile, invalid_request, busy, not_running,
    entropy, access_denied, launch_failed, job_failed, stdin_failed, timeout, cancelled,
    process_failed, process_exited, stop_failed, controller_unavailable, controller_identity,
    controller_auth, controller_http, invalid_response, config_mismatch, tunnel_conflict,
    tunnel_unavailable, tunnel_changed, route_changed, probe_failed, protection_failed, hotspot_busy, internal,
    image_missing, image_mismatch, conflict, confirmation_required,
    precheck_failed, precheck_timeout, reload_unsent, reload_restored, rollback_failed
};
struct Status {
    Error error = Error::none;
    std::uint32_t native_code = 0;
    bool forced = false; // A stop needed forced termination of our child.
    bool ok() const noexcept { return error == Error::none; }
};
template<class T> struct Result {
    Status status;
    T value{};
    bool ok() const noexcept { return status.ok(); }
};

struct Launch {
    std::wstring executable, home;
    std::string yaml;
    std::uint16_t controller_port = 0;
    std::string secret;
    bool tun = false;
    std::string tun_name;
    std::string expected_sha256; // Managed installs only. Check through the pinned file handle.
};
struct ProcessState {
    bool running = false;
    std::uint32_t exit_code = 0;
};
struct Metrics {
    std::uint64_t upload_total = 0, download_total = 0; // Bytes since the child's last counter reset.
    std::uint32_t connections = 0;
    std::chrono::steady_clock::time_point sampled_at{};
};
struct ImagePin { virtual ~ImagePin() = default; };
struct Adapter {
    std::string id; // canonical lowercase GUID without braces
    std::uint64_t luid = 0;
    bool operator==(const Adapter&) const = default;
};

// Lifecycle of the core child process. The default Windows platform owns a
// local job object; the desktop can supply a backend that asks a privileged
// system service to launch and stop the same pinned core image.
class ProcessBackend {
public:
    virtual ~ProcessBackend() = default;
    // Resolve a TUN launch before any policy is compiled or the old session
    // is stopped. The manager verifies a distinct copy against the catalog
    // digest and passes this exact path back to start().
    virtual Result<std::wstring> runtime_executable(const Launch& launch, std::chrono::milliseconds) {
        return {{}, launch.executable};
    }
    virtual Status start(const Launch&, std::chrono::milliseconds timeout) = 0;
    virtual Result<ProcessState> poll() = 0;
    virtual Status stop(std::chrono::milliseconds timeout) = 0;
    virtual std::uint32_t pid() const noexcept = 0;
    virtual std::optional<std::uint64_t> working_set() const noexcept { return {}; }
};

// Single owner, serialized by Manager except for opt-in sampling and logging below.
// No shell, public listener or arbitrary request interface exposed to the UI.
// All timeout values are budgets.
class Platform {
public:
    virtual ~Platform() = default;
    virtual conflict::Observation inspect(const conflict::Target&) { return {}; }
    virtual Result<std::unique_ptr<ImagePin>> pin_image(const std::wstring&, std::string_view,
                                                        std::chrono::milliseconds) {
        return {{Error::image_mismatch}}; // A platform must explicitly support managed installs.
    }
    virtual Result<std::wstring> runtime_executable(const Launch& launch, std::chrono::milliseconds) {
        return {{}, launch.executable};
    }
    virtual Result<std::string> secret() = 0; // 32 random bytes, encoded as 64 lowercase hex digits
    virtual Status start(const Launch&, std::chrono::milliseconds timeout) = 0;
    virtual Status prepare_home(const std::wstring&) { return {}; }
    // Cold checks run in a disposable verifier before the first listener
    // exists. Platforms that authenticate a live child can separate the two.
    virtual Status validate_start(const Launch& launch, std::chrono::milliseconds timeout) {
        return validate_config(launch, timeout);
    }
    // Validate a pinned replacement on stdin while the current instance
    // still owns its controller. No requests are sent with the new token.
    virtual Status validate_replacement(const Launch&, std::chrono::milliseconds) { return {Error::invalid_request}; }
    // A hot edit is authorized only for a verified, already running child.
    virtual Status validate_config(const Launch&, std::chrono::milliseconds) { return {Error::invalid_request}; }
    virtual Status reload_config(std::string_view, std::chrono::milliseconds) { return {Error::invalid_request}; }
    virtual Result<ProcessState> poll() = 0;
    virtual std::uint32_t pid() const noexcept = 0;
    virtual Result<std::string> get(std::string_view path, std::chrono::milliseconds timeout) = 0;
    // A user-initiated latency test may have a long deadline. Abandon it
    // promptly when its UI ticket is released or the application exits.
    virtual Result<std::string> get_probe(std::string_view path, std::chrono::milliseconds timeout,
                                          std::stop_token stop) {
        if (stop.stop_requested()) return {{Error::cancelled}};
        return get(path, timeout);
    }
    // One additional, cancellable reader of the authenticated local /logs
    // response. Deliver body chunks synchronously, never headers or errors.
    using LogSink = std::function<void(std::string_view)>;
    static constexpr std::string_view log_path = "/logs?level=debug";
    virtual Status stream_logs(std::stop_token, const LogSink&) { return {Error::invalid_request}; }
    // Opt-in platforms support one concurrent reader for working_set() and
    // get("/connections") while running. It is joined before stop or restart.
    virtual bool supports_metrics() const noexcept { return false; }
    virtual std::optional<std::uint64_t> working_set() const noexcept { return {}; }
    virtual Result<std::optional<Adapter>> tunnel() = 0; // empty means confirmed absent
    virtual Status verify_routes(const Adapter&, bool ipv6, std::uint64_t uplink_luid,
                                 const std::vector<strict::ProxyEndpoint>& first_hops) = 0;
    virtual Status stop(std::chrono::milliseconds timeout) = 0;
};

#ifdef _WIN32
// Native target only. Offline tests inject an in-memory platform instead.
std::unique_ptr<Platform> make_windows_platform(std::shared_ptr<ProcessBackend> process = {});
#endif

} // namespace fc::core
