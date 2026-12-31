#pragma once

#include "mihomo_profile.h"
#include <cstdint>
#include <memory>
#include <string_view>

namespace fc::mihomo {

struct RuntimeIssue {
    std::string key, field;
};

struct ClientTunnel {
    std::string options, exclusions;
    bool stack = false, hijack = false, strict = false;
};

struct ClientListener {
    std::uint16_t port;
    bool udp;
    std::string field;
    bool operator==(const ClientListener&) const = default;
};

// Configuration metadata for resolved Home hops. Never infer a binding
// from YAML names or treat the configured dialer as a measured connection.
struct RouteLabel {
    std::string alias, name, dialer;
};
using RouteLabels = std::vector<RouteLabel>;

// A document approved for the desktop host. Only the compiler can produce
// one. The caller never supplies the private listener configuration.
class ClientYaml final {
public:
    ClientYaml(const ClientYaml&) = delete;
    ClientYaml& operator=(const ClientYaml&) = delete;
    const Profile& profile() const { return profile_; }
    std::uint16_t controller_port() const { return controller_; }
    const std::string& source() const { return source_; }
    bool runtime_only() const { return source_.empty(); }
    const std::string& body() const { return body_; }
    std::string_view without_tun() const { return std::string_view(body_).substr(0, base_size_); }
    std::string managed_body(bool tun) const {
        if (managed_base_.empty()) return tun ? std::string(without_tun()) : body_;
        return tun ? managed_base_ : managed_base_ + body_.substr(base_size_);
    }
    bool same_lan(const ClientYaml& other) const;
    const ClientTunnel& tunnel() const { return tunnel_; }
    const auto& listeners() const { return listeners_; }
    const RouteLabels& route_labels() const { return route_labels_; }
    const std::string& proxy_auth() const {
        static const std::string empty;
        return authentication_.empty() ? empty : authentication_.front();
    }
private:
    ClientYaml() = default;
    friend std::shared_ptr<const ClientYaml> compile_client_yaml(std::string_view, std::uint16_t, bool, RuntimeIssue*, RouteLabels);
    Profile profile_;
    ClientTunnel tunnel_;
    std::vector<ClientListener> listeners_;
    RouteLabels route_labels_;
    std::size_t base_size_ = 0;
    std::vector<std::string> authentication_, skip_auth_;
    std::uint16_t controller_ = 0;
    std::string source_, body_, managed_base_;
};

// Home injects protected credentials into the launch body only. There is
// deliberately no text the editor can load, copy or save in this case.
std::shared_ptr<const ClientYaml> compile_client_yaml(std::string_view source, std::uint16_t controller,
                                                     bool runtime_only = false, RuntimeIssue* issue = nullptr,
                                                     RouteLabels labels = {});

// Home may reuse a saved plan without permission to expose its LAN port.
// The returned launch copy must never be written back into that plan.
std::shared_ptr<const ClientYaml> loopback_only(const ClientYaml& input);

} // namespace fc::mihomo
