#pragma once

#include <fc/core_logs.h>
#include "readback.h"

#include <condition_variable>
#include <thread>

namespace fc::core::logs {

// Controller messages can quote errors from a provider, including its entire
// request URL or credentials. Suppress the whole payload before publishing it.
// A partial replacement could leave a second parameter or a URL path visible.
inline bool sensitive(std::string_view text) {
    if (text.find_first_of("@?") != text.npos || text.find("://") != text.npos ||
        text.find("\xe2\x80\xa8") != text.npos || text.find("\xe2\x80\xa9") != text.npos) return true;
    std::string lower;
    lower.reserve(text.size());
    unsigned opaque = 0;
    for (unsigned char c : text) {
        if (c < 0x20 || c == 0x7f) return true;
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        lower.push_back(static_cast<char>(c));
        // Includes controller secrets, UUIDs and unlabelled base64 key material.
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '+' || c == '/') {
            if (++opaque >= 32) return true;
        } else opaque = 0;
    }
    for (auto term : {"authorization", "authentication", "bearer", "basic ", "cookie", "password",
                      "passwd", "passphrase", "pwd", "username", "user ", "uuid", "secret",
                      "token", "credential", "private-key", "private_key", "private key", "privatekey",
                      "api-key", "api_key", "apikey", "access-key", "psk", "auth ",
                      "%2f", "%3a", "%40", "%3d", "/subscribe", "/sub/", "密码", "密钥", "令牌", "账号"})
        if (lower.find(term) != lower.npos) return true;
    // Also catch short keys in quoted JSON, YAML and command diagnostics.
    for (std::string_view key : {"user", "auth", "pass", "key", "login", "account", "id"}) {
        for (auto at = lower.find(key); at != lower.npos; at = lower.find(key, at + key.size())) {
            if (at && lower[at - 1] >= 'a' && lower[at - 1] <= 'z') continue;
            const auto next = lower.find_first_not_of(" \"'", at + key.size());
            if (next != lower.npos && (lower[next] == ':' || lower[next] == '=')) return true;
        }
    }
    return false;
}

// /logs is a live NDJSON feed. Reads can split UTF-8 and JSON at arbitrary
// byte boundaries. Never treat a malformed response as plaintext.
class Decoder {
    LogInbox& inbox_;
    static constexpr std::size_t limit = 16384;
    std::string line_;
    bool discard_ = false;

    void emit() {
        const auto doc = readback::parse(line_, limit);
        if (!doc) return;
        auto* root = yyjson_doc_get_root(doc.get());
        if (!readback::object(root)) return;
        const auto type = readback::string(yyjson_obj_get(root, "type"));
        const auto payload = readback::string(yyjson_obj_get(root, "payload"));
        if (payload.empty()) return;
        using Level = LogMessage::Level;
        Level level;
        if (type == "info") level = Level::info;
        else if (type == "warning" || type == "warn") level = Level::warning;
        else if (type == "error" || type == "fatal") level = Level::error;
        else if (type == "debug") level = Level::debug;
        else return;
        inbox_.push({level, sensitive(payload) ? std::string{} : std::string(payload)});
    }
public:
    explicit Decoder(LogInbox& inbox) : inbox_(inbox) {}
    void feed(std::string_view bytes) {
        while (!bytes.empty()) {
            const auto end = bytes.find('\n');
            const auto part = bytes.substr(0, end);
            if (part.size() > limit - line_.size()) discard_ = true;
            if (!discard_) line_.append(part);
            if (end == bytes.npos) return;
            if (!discard_ && !line_.empty()) emit();
            discard_ = false;
            line_.clear();
            bytes.remove_prefix(end + 1);
        }
    }
};

inline void follow(std::stop_token stop, LogInbox& inbox, auto&& subscribe) {
    using namespace std::chrono_literals;
    auto delay = 250ms;
    std::mutex mutex;
    std::condition_variable_any wake;
    while (!stop.stop_requested()) {
        // No replay or cursor. A partial last line belongs to this socket only.
        Decoder decoder(inbox);
        const auto status = subscribe(stop, [&](std::string_view bytes) {
            if (!stop.stop_requested()) {
                decoder.feed(bytes);
                delay = 250ms;
            }
        });
        if (status.error == Error::invalid_request || status.error == Error::process_exited ||
            status.error == Error::cancelled || stop.stop_requested()) break;
        std::unique_lock lock(mutex);
        wake.wait_for(lock, stop, delay, [] { return false; });
        delay = std::min(delay * 2, 5000ms);
    }
}

} // namespace fc::core::logs
