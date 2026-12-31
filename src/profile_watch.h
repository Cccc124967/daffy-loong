#pragma once
#include <chrono>
#include <filesystem>

namespace fc {
// Owned and polled by one UI thread. A signal invalidates the cached comparison,
// never the editor or the running configuration.
class ProfileWatch {
    std::filesystem::path directory_;
    std::chrono::steady_clock::time_point next_check_{};
public:
    bool check(const std::filesystem::path& directory);
};
}
