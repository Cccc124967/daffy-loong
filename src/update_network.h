#pragma once
#include <optional>

namespace fc {
// Only observed, app-owned capabilities cross an update. In particular no
// configuration, listener port, subscription, or credentials belong here.
struct UpdateNetworkState {
    bool core = false, proxy = false, tun = false;
    bool operator==(const UpdateNetworkState&) const = default;
};

struct UpdateNetworkView {
    UpdateNetworkState live;
    bool busy = false, checking = false, failed = false;
    bool protected_session = false, sharing = false;

    const char* blocker() const {
        if (protected_session) return "maintenance.setupProtected";
        if (sharing) return "maintenance.setupSharing";
        if (busy || failed || (!live.core && (live.tun || live.proxy))) return "maintenance.setupBlocked";
        return nullptr;
    }
};

// This is entered only after Setup signals the user's Install click. Never
// authorize replacement in the tick which merely *requests* a stop.
struct UpdateTransition {
    enum class Step { wait, prepare, permit, abort };
    std::optional<UpdateNetworkState> before;
    Step next(const UpdateNetworkView& view, bool wizard_alive) const {
        if (!wizard_alive || view.failed || view.protected_session || view.sharing) return Step::abort;
        if (view.checking || view.busy) return Step::wait;
        if (!before) return view.blocker() ? Step::abort : Step::prepare;
        return view.live == UpdateNetworkState{} ? Step::permit : Step::abort;
    }
};
} // namespace fc
