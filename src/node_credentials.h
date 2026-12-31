#pragma once
#include "home_model.h"
#include <filesystem>
#include <optional>
#include <string_view>

namespace fc {

// Paths and service names may carry tokens. Keep them with the credential,
// outside the public catalog, even for nodes that use no TLS.
struct NodeTransport {
    std::string ws_path, ws_host, grpc_service;
    bool reality = false, vision = false;
    std::string public_key, short_id, fingerprint = "chrome";
    bool operator==(const NodeTransport&) const = default;
};

// Short-lived, read on demand. Never copy secrets into Endpoint or Home.
struct LocalCredentials {
    std::string username, password, uuid;
    NodeTransport transport;
    LocalCredentials(std::string_view account, std::string_view secret, bool is_uuid,
                     const NodeTransport& transport = {});
    LocalCredentials(const LocalCredentials&) = delete;
    LocalCredentials& operator=(const LocalCredentials&) = delete;
    ~LocalCredentials();
};

// For a node with has_credentials, failure must never imply anonymous access.
std::optional<LocalCredentials> local_credentials(const Endpoint& node);

namespace detail {
inline constexpr std::string_view credential_format = "dpapi-v1";
void discard_credentials(const Endpoint& node) noexcept;

class PendingCredentials {
public:
    PendingCredentials() = default;
    PendingCredentials(const PendingCredentials&) = delete;
    PendingCredentials& operator=(const PendingCredentials&) = delete;
    ~PendingCredentials();
    bool stage(const Endpoint& node, std::string_view username, std::string_view secret,
               const NodeTransport& transport = {});
    void commit() noexcept { file_.clear(); }
private:
    std::filesystem::path file_;
};
} // namespace detail
} // namespace fc
