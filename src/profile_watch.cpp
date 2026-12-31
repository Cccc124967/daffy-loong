#include "profile_watch.h"
#include <chrono>
#ifdef FC_SAYA_WATCH
#include <saya_file/saya_watch.h>
#endif

namespace fc {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

struct ProfileWatch::State {
    std::filesystem::path directory;
    Clock::time_point retry{}, verify{};
#ifdef FC_SAYA_WATCH
    saya::FileWatchService service;
#endif
};
ProfileWatch::ProfileWatch() : state(std::make_unique<State>()) {}
ProfileWatch::~ProfileWatch() = default;

bool ProfileWatch::native() const {
#ifdef FC_SAYA_WATCH
    return state->service.watch_count() != 0;
#else
    return false;
#endif
}

bool ProfileWatch::check(const std::filesystem::path& directory) {
    auto& s = *state;
    const auto now = Clock::now();
    bool scan = s.directory != directory;
    if (scan) {
        s.directory = directory;
        s.retry = {};
#ifdef FC_SAYA_WATCH
        s.service.close_all();
#endif
    }
#ifdef FC_SAYA_WATCH
    if (!directory.empty() && !native() && now >= s.retry) {
        s.retry = now + 2s;
        if (s.service.watch_folder({directory}, 180)) scan = true;
    }
    // Full comparison also handles a batch overflow, rename-over saves, or
    // a file that was changed back before its events reached the UI.
    saya::FileWatchBatch batch;
    while (s.service.poll(batch)) {
        scan = true;
        if (batch.needs_rescan) {
            s.service.close_all();
            break;
        }
    }
#endif
    if (!scan && now < s.verify) return false;
    s.verify = now + (native() ? 15s : 1s);
    return true;
}
}
