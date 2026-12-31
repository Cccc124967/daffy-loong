#include "profile_watch.h"

namespace fc {
bool ProfileWatch::check(const std::filesystem::path& directory) {
    const auto now = std::chrono::steady_clock::now();
    if (directory == directory_ && now < next_check_) return false;
    directory_ = directory;
    next_check_ = now + std::chrono::seconds(1);
    return true;
}
}
