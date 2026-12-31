#pragma once

#include "home_model.h"
#include "node_credentials.h"
#include "shadowsocks.h"
#include <algorithm>

namespace fc {

// Raw subscription locations stay in the form until explicitly submitted.
struct NodeDraft {
    std::string name, link, code = "JP", protocol = "VLESS", username, credential;
    NodeOptions options;
    NodeTransport transport;
    bool from_file = false;
    std::string target, original_name, previous_snapshot;
    int revision = 0, refresh_hours = 0;
    bool keep_auth = false, has_auth = false;
    bool operator==(const NodeDraft&) const = default;
    bool editing() const { return !target.empty(); }

    bool insecure() const {
        const auto i = link.find_first_not_of(" \t");
        if (i == link.npos || from_file) return false;
        auto scheme = link.substr(i, 7);
        for (auto& c : scheme) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        return scheme == "http://";
    }
    bool uuid() const { return protocol == "VLESS"; }
    bool quic() const { return protocol == "Hysteria2"; }
    bool shadowsocks() const { return protocol == "Shadowsocks"; }
    bool socks() const { return protocol == "SOCKS5"; }
    bool account_auth() const { return socks() || protocol == "HTTP" || protocol == "HTTPS"; }
    bool tls() const { return uuid() ? options.tls : protocol == "HTTPS" || protocol == "Trojan" || quic(); }

    const char* default_port() const {
        return socks() ? "1080" : protocol == "HTTP" ? "8080" : "443";
    }

    static NodeDraft manual() { return NodeDraft{}.with_protocol("SOCKS5"); }

    // The edit form never receives saved passwords, usernames or UUIDs.
    static NodeDraft edit(const Endpoint& item, int revision);
    static NodeDraft edit(const Subscription& item, int revision) {
        NodeDraft d;
        d.name = d.original_name = item.name;
        d.target = item.id;
        d.previous_snapshot = item.snapshot;
        d.revision = revision;
        d.refresh_hours = item.refresh_hours;
        return d;
    }

    static std::string interval_label(Language lang, int hours) {
        if (hours == 0) return tr(lang, "home.node.manualOnly");
        if (hours == 1) return tr(lang, "home.node.hourly");
        return tf(lang, "home.node.hours", hours);
    }
    static std::vector<std::string> intervals(Language lang) {
        std::vector<std::string> labels;
        for (int h : {0, 1, 6, 12, 24}) labels.push_back(interval_label(lang, h));
        return labels;
    }
    NodeDraft with_interval(Language lang, const std::string& label) const {
        auto d = *this;
        for (int h : {0, 1, 6, 12, 24})
            if (label == interval_label(lang, h)) d.refresh_hours = h;
        return d;
    }

    static std::string region(std::string value) {
        for (char& c : value) if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        return value == "UK" ? "GB" : value;
    }

    int key_bytes() const { return shadowsocks() ? ss2022_key_bytes(options.cipher) : 0; }

    NodeDraft with_cipher(const std::string& next) const {
        auto result = *this;
        result.options.cipher = next;
        return result;
    }

    static const std::vector<std::string>& fingerprints() {
        static const std::vector<std::string> choices{"chrome","firefox","safari","ios","android","edge"};
        return choices;
    }
    NodeDraft with_reality(bool enabled) const {
        auto result = *this;
        auto& t = result.transport;
        t.reality = enabled && uuid() && tls();
        if (!t.reality) { t.public_key.clear(); t.short_id.clear(); t.fingerprint = "chrome"; }
        return result;
    }
    NodeDraft toggle_tls() const {
        auto result = with_reality(false);
        result.options.tls = !options.tls;
        result.transport.vision = false;
        return result;
    }
    NodeDraft with_network(const std::string& next) const {
        auto result = *this;
        result.options.network = next;
        if (next != "TCP") result.transport.vision = false;
        if (next != "WebSocket") { result.transport.ws_path.clear(); result.transport.ws_host.clear(); }
        if (next != "gRPC") result.transport.grpc_service.clear();
        return result;
    }

    NodeDraft with_protocol(const std::string& next) const {
        if (next == protocol) return *this;
        auto result = *this;
        result.protocol = next;
        result.transport = {};
        result.keep_auth = result.has_auth = false;
        if (quic()) { result.options.network = "TCP"; result.options.tcp = true; }
        if (options.port.empty() || options.port == default_port()) result.options.port = result.default_port();
        // Do not carry an entered password into a different protocol.
        result.username.clear();
        result.credential.clear();
        return result;
    }

    std::string transport_problem() const;
    std::string problem(bool local) const {
        if (name.find_first_not_of(" \t") == name.npos) return local ? tr("home.node.needName") : tr("home.node.needFeed");
        if (!local) return (editing() && link.empty()) || (from_file && !link.empty()) ? std::string{} : link_problem(link);
        if (auto error = node_problem(protocol, options); !error.empty()) return error;
        if (auto error = transport_problem(); !error.empty()) return error;
        if (editing() && keep_auth) return {};
        if (account_auth()) {
            if (username.empty() && credential.empty()) return {};
            if (username.find_first_not_of(" \t") == username.npos) return tr("home.node.needAccount");
            if (credential.empty()) return tr("home.node.needPassword");
        } else if (uuid()) {
            if (credential.empty()) return tr("home.node.needUuid");
            const auto message = tr("home.node.invalidUuid");
            if (credential.size() != 36) return message;
            for (size_t i = 0; i < credential.size(); ++i) {
                const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
                const auto c = credential[i];
                if (dash ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') ||
                                          (c >= 'a' && c <= 'f'))) return message;
            }
        } else if (shadowsocks() && !valid_ss2022_password(options.cipher, credential)) {
            return tf("home.node.ssKey", key_bytes());
        } else if (credential.empty()) return tr("home.node.needSecret");
        return {};
    }
};

// Both manual entry points submit the whole draft. Only the public connection
// options are copied into the catalog.
Home add_local(const Home& state, const NodeDraft& draft);
Home edit_local(const Home& state, const NodeDraft& draft);
Home edit_subscription(const Home& state, const NodeDraft& draft);
Home remove_entry(const Home& state, const NodeDraft& draft);
std::string removal_impact(Language lang, const Home& home, const NodeDraft& draft);

} // namespace fc
