#pragma once
#include <filesystem>
#include <memory>

namespace fc {
// Owned and polled by one UI thread. A signal invalidates the cached comparison,
// never the editor or the running configuration.
class ProfileWatch {
    struct State;
    std::unique_ptr<State> state;
public:
    ProfileWatch();
    ~ProfileWatch();
    bool check(const std::filesystem::path& directory);
    bool native() const;
};
}
