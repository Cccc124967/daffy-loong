#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace fc::core::update {

enum class Architecture { amd64, arm64 };
enum class Error {
    none, invalid_options, invalid_path, busy, cancelled, timeout, transport, http,
    redirect, too_large, invalid_release, no_asset, missing_digest, size_mismatch,
    hash_mismatch, hash_failed, invalid_archive, invalid_image, wrong_architecture,
    storage, corrupt_install, conflict, downgrade, no_previous, not_installed, internal
};
struct Status {
    Error error = Error::none;
    std::uint32_t native_code = 0;
    bool ok() const noexcept { return error == Error::none; }
};
template<class T> struct Result {
    Status status;
    T value{};
    bool ok() const noexcept { return status.ok(); }
};
const char* describe(Error) noexcept;

struct Installed {
    std::string version; // Canonical vMAJOR.MINOR.PATCH
    std::string sha256;  // Lowercase hex digest of the extracted executable
    std::wstring path;   // Derived locally, never supplied by the server
    bool operator==(const Installed&) const = default;
};
struct Inventory {
    std::optional<Installed> current, previous;
    bool operator==(const Inventory&) const = default;
};

// Snapshot of a previously verified installation. The native launcher also
// checks the digest through the pinned image handle before CreateProcess.
class Catalog {
public:
    virtual ~Catalog() = default;
    virtual Result<Installed> selected() const = 0;
};

using Cancelled = std::function<bool()>;
using Progress = std::function<void(std::uint64_t received)>;
class Source {
public:
    virtual ~Source() = default;
    virtual Result<std::string> get(std::string_view url, std::size_t limit,
        std::chrono::milliseconds timeout, const Cancelled& cancelled, const Progress& progress) = 0;
};
#ifdef _WIN32
std::unique_ptr<Source> make_windows_source();
// Dedicated, repository-scoped source for the desktop updater. No source
// is created unless a valid owner/repository was configured at build time.
std::unique_ptr<Source> make_windows_app_source(std::string_view repository);
#endif

struct Options {
    std::wstring directory; // Dedicated local directory under an existing trusted parent.
#if defined(_M_ARM64) || defined(__aarch64__)
    Architecture architecture = Architecture::arm64;
#else
    Architecture architecture = Architecture::amd64;
#endif
    std::chrono::milliseconds metadata_timeout{15000}, download_timeout{180000};
};

enum class Operation { none, inspect, check, download, install, rollback, automatic };
enum class Phase { idle, inspecting, checking, downloading, verifying, installing, rolling_back };
struct Snapshot {
    std::uint64_t revision = 0;
    Operation pending = Operation::none, last = Operation::none;
    Phase phase = Phase::idle;
    Status result;
    Inventory inventory;
    std::string latest, asset, downloaded;
    std::uint64_t received = 0, total = 0;
    bool available = false, automatic = false;
    std::chrono::minutes interval{0};
    std::optional<std::chrono::system_clock::time_point> next_check;
    bool ready() const noexcept { return pending == Operation::none; }
};

// One worker. Constructing never opens a file, schedules a check or touches the network.
class Updater final : public Catalog {
public:
    Updater(Options, std::unique_ptr<Source>);
    ~Updater();
    Updater(const Updater&) = delete;
    Updater& operator=(const Updater&) = delete;

    Status request_inspect(); // Local inventory only
    Status request_check();
    Status request_download(); // Verify and hold a single package in memory
    // A revision pins a manual action to the displayed selection. In that form
    // install requires a verified in-memory package and never initiates a fetch.
    Status request_install(std::optional<std::uint64_t> revision = {});
    Status request_rollback(std::optional<std::uint64_t> revision = {});
    Status cancel();
    Status set_auto_update(bool enabled, std::chrono::minutes interval = std::chrono::hours(24),
                           bool check_now = true);
    Snapshot snapshot() const;
    Result<Installed> selected() const override;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#ifdef _WIN32
std::shared_ptr<Updater> make_windows_updater(Options);
#endif

} // namespace fc::core::update
