#pragma once

#include "client_yaml.h"
#include "protection_mode.h"
#include <fc/strict.h>
#include <functional>

namespace fc::mihomo {

// The host supplies one trusted, pinned numeric address or an empty string.
// No resolver is consulted for a literal IP or an unreferenced outbound.
using ResolvePeer = std::function<std::string(std::string_view)>;

struct ProtectedYaml {
    // Private runtime copy. The manager adds the private controller and
    // protected TUN options. Never persist, merge or display this payload.
    std::string yaml, probe_target, error;
    // The exact wire endpoints required by this graph. The caller is
    // responsible for deciding whether to authorize these endpoints.
    std::vector<strict::ProxyEndpoint> first_hops;
    bool allow_direct = false; // At least one explicit smart-mode exception.
    bool ok() const noexcept {
        return error.empty() && !yaml.empty() && !probe_target.empty() && !first_hops.empty();
    }
};

[[nodiscard]] ProtectedYaml compile_protected_yaml(const ClientYaml&, ProtectionMode,
                                                  const ResolvePeer& resolve = {});

} // namespace fc::mihomo
