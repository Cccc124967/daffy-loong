#pragma once
#include "update_network.h"
#include <memory>
#include <string_view>

namespace fc {
struct AppPackage;

// Process entry, before acquiring the single-instance mutex.
bool await_predecessor(std::string_view args);

// UI thread only. A null package restarts the same executable without writing.
enum class Relaunch { idle, preparing, accepted, failed, setup_closed, setup_failed, setup_blocked, setup_ready };
bool begin_relaunch(std::shared_ptr<const AppPackage> package);
Relaunch poll_relaunch();
bool preparing_relaunch();
bool restarting();
#ifdef _WIN32
void cleanup_previous_setup() noexcept;
void read_update_resume(std::string_view args);
std::optional<UpdateNetworkState> take_update_resume();
bool setup_waiting();
bool save_update_resume(UpdateNetworkState);
Relaunch finish_setup(bool allow);
#endif
} // namespace fc
