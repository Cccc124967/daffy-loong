#pragma once

#include <fc/hotspot.h>
#include <fc/network_lock.h>

namespace fc::strict {

// One guard per hotspot Service/Session. A missing controller, stale generation,
// or local-proxy-only policy yields a denying guard, never an unguarded hotspot.
// Keep the independent TunGuard for the trusted runtime's live ownership check.
[[nodiscard]] std::shared_ptr<hotspot::ForwardGuard> make_hotspot_guard(
    std::shared_ptr<NetworkLock> controller, std::uint64_t online_generation);

} // namespace fc::strict
