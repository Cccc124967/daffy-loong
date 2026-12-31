#pragma once
#include <memory>
#include <string_view>

namespace fc {
struct AppPackage;

// Process entry, before acquiring the single-instance mutex.
bool await_predecessor(std::string_view args);

// UI thread only. A null package restarts the same executable without writing.
enum class Relaunch { idle, preparing, accepted, failed, setup_closed, setup_failed, setup_blocked };
bool begin_relaunch(std::shared_ptr<const AppPackage> package);
Relaunch poll_relaunch(bool install_allowed = true);
bool preparing_relaunch();
bool restarting();
#ifdef _WIN32
void cleanup_previous_setup() noexcept;
#endif
} // namespace fc
