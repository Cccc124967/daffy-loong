#include "node_credentials.h"
#include "local_ini.h"
#include "protected_file.h"

namespace fc {
namespace {
using protected_file::put;
constexpr std::size_t max_storage = 16 * 1024;
// Form limits are in characters. Allow a full UTF-8 code point per character.
constexpr std::size_t max_username = 128 * 4, max_secret = 256 * 4;

std::filesystem::path credential_path(const Endpoint& node) {
    const auto& id = node.id;
    if (!node.has_credentials || node.source != local_source || node.subscription_node || node.retired ||
        node.options.server.empty() || id.size() < 2 || id.size() > 48 || id.front() != 'n' ||
        id.find_first_not_of("0123456789abcdef", 1) != id.npos) return {};
    const auto dir = ini::path(ini::File::catalog).parent_path();
    if (dir.empty()) return {};
    const auto& version = node.credential_version;
    if (version.size() > 48 || version.find_first_not_of("0123456789abcdef") != version.npos) return {};
    return dir / ("node-" + id + (version.empty() ? "" : "-" + version) + ".bin");
}

// Binding is inside the protected payload. A swapped file or a redirected
// catalog entry must not supply credentials to a different connection.
std::string binding(const Endpoint& node) {
    std::string data(node.credential_version.empty() ? "FCNODE01" : "FCNODE02");
    if (!node.credential_version.empty()) put(data, node.credential_version);
    const auto& o = node.options;
    put(data, node.id); put(data, node.protocol);
    put(data, o.server); put(data, o.port); put(data, o.network);
    put(data, o.tls); put(data, o.sni); put(data, o.cipher);
    put(data, o.tcp); put(data, o.udp);
    return data;
}
} // namespace

LocalCredentials::LocalCredentials(std::string_view account, std::string_view secret, bool is_uuid,
                                   const NodeTransport& options)
    : username(account), password(is_uuid ? std::string_view{} : secret),
      uuid(is_uuid ? secret : std::string_view{}), transport(options) {}

LocalCredentials::~LocalCredentials() {
    for (auto* field : {&username, &password, &uuid, &transport.ws_path, &transport.ws_host,
                        &transport.grpc_service, &transport.public_key, &transport.short_id})
        platform_text::wipe(field->data(), field->size());
}

std::optional<LocalCredentials> local_credentials(const Endpoint& node) try {
    protected_file::Blob plain;
    if (!protected_file::read(credential_path(node), plain, max_storage)) return {};
    const auto prefix = binding(node);
    if (!plain.view().starts_with(prefix)) return {};
    protected_file::Input in{plain.view().substr(prefix.size())};
    const auto username = in.view(max_username);
    const auto secret = in.view(max_secret);
    // Older records end after the secret. A tagged extension can only be
    // read after the existing record binding has been authenticated.
    NodeTransport options;
    if (!in.data.empty()) {
        if ((node.protocol != "VLESS" && node.protocol != "Trojan") ||
            in.view(16) != "transport-v1") return {};
        options.ws_path = in.text(4096);
        options.ws_host = in.text(1024);
        options.grpc_service = in.text(1024);
        options.reality = in.number(1) != 0;
        options.vision = in.number(1) != 0;
        options.public_key = in.text(43);
        options.short_id = in.text(16);
        options.fingerprint = in.text(32);
    }
    if (secret.empty() || !in.data.empty()) return {};
    return std::optional<LocalCredentials>(std::in_place, username, secret, node.protocol == "VLESS", options);
} catch (...) { return {}; }

bool detail::PendingCredentials::stage(const Endpoint& node, std::string_view username,
                                       std::string_view secret, const NodeTransport& options) try {
    if (!file_.empty() || username.size() > max_username || secret.empty() || secret.size() > max_secret)
        return false;
    auto dest = credential_path(node);
    if (dest.empty()) return false;
    auto data = binding(node);
    data.reserve(data.size() + 256 + username.size() + secret.size() + options.ws_path.size() +
                 options.ws_host.size() + options.grpc_service.size());
    put(data, username);
    put(data, secret);
    if (options != NodeTransport{}) {
        put(data, std::string_view("transport-v1"));
        put(data, options.ws_path);
        put(data, options.ws_host);
        put(data, options.grpc_service);
        put(data, options.reality);
        put(data, options.vision);
        put(data, options.public_key);
        put(data, options.short_id);
        put(data, options.fingerprint);
    }
    if (!protected_file::write_new(dest, data, max_storage)) return false;
    file_ = std::move(dest);
    const auto check = local_credentials(node);
    return check && check->username == username && check->transport == options &&
           (node.protocol == "VLESS" ? check->uuid : check->password) == secret;
} catch (...) { return false; }

detail::PendingCredentials::~PendingCredentials() {
    if (!file_.empty()) platform_text::remove_file(file_);
}

void detail::discard_credentials(const Endpoint& node) noexcept try {
    const auto file = credential_path(node);
    if (!file.empty()) platform_text::remove_file(file);
} catch (...) {}
} // namespace fc
