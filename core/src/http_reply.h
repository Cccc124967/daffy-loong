#pragma once

#include <fc/core_platform.h>
#include <algorithm>
#include <charconv>
#include <utility>

namespace fc::core::http {

inline constexpr std::size_t body_limit = 512 * 1024;
// A connection table can contain thousands of metadata records. Only the
// metrics worker is allowed this larger bound, never the health checks.
inline constexpr std::size_t connections_limit = 4 * 1024 * 1024;

// Each write has a fixed method and path. The shutdown PATCH shares its path
// with the configuration GET, so its response policy must be explicit.
inline constexpr std::string_view reload_path = "/configs?force=true";
inline constexpr std::string_view disable_tun_path = "/configs";
inline constexpr std::size_t yaml_limit = 8 * 1024 * 1024;

namespace detail {
inline bool valid_token(std::string_view token) {
    return token.size() == 64 && token.find_first_not_of("0123456789abcdef") == token.npos;
}
inline void json_headers(std::string& out, std::uint16_t port, std::string_view token, std::size_t size) {
    out.append(" HTTP/1.1\r\nHost: 127.0.0.1:").append(std::to_string(port));
    out.append("\r\nContent-Type: application/json\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\nAuthorization: Bearer ");
    out.append(token).append("\r\nContent-Length: ").append(std::to_string(size)).append("\r\n\r\n");
}
} // namespace detail

inline bool disable_tun_request(std::string& out, std::uint16_t port, std::string_view token) {
    if (!out.empty() || !port || !detail::valid_token(token)) return false;
    constexpr std::string_view body = R"({"tun":{"enable":false}})";
    out.reserve(body.size() + 320);
    out.append("PATCH ").append(disable_tun_path);
    detail::json_headers(out, port, token, body.size());
    out.append(body);
    return true;
}

// Send the checked bytes as payload, never a file path the core could
// resolve again after validation.
inline bool reload_request(std::string& out, std::uint16_t port, std::string_view token,
                           std::string_view yaml) {
    if (!out.empty() || !port || !detail::valid_token(token) ||
        yaml.empty() || yaml.size() > yaml_limit) return false;
    constexpr std::string_view prefix = "{\"payload\":\"", suffix = "\"}";
    auto size = prefix.size() + yaml.size() + suffix.size();
    for (const unsigned char ch : yaml) {
        if (ch == '"' || ch == '\\' || ch == '\n' || ch == '\r' || ch == '\t') ++size;
        else if (ch < 32) return false; // No other raw ASCII controls in YAML.
    }

    // Reserve once, before adding any sensitive data. WindowsPlatform wipes
    // this buffer at scope exit, including on a timeout or failed exchange.
    out.reserve(size + 320);
    out.append("PUT ").append(reload_path);
    detail::json_headers(out, port, token, size);
    out.append(prefix);
    for (const char ch : yaml) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out += ch; break;
        }
    }
    out.append(suffix);
    return true;
}

// A controller request can never supply its own scheme, authority, headers,
// or HTTP method. Query values are already percent-encoded by the manager.
inline bool valid_path(std::string_view path) {
    if (path == "/version" || path == "/configs" || path == "/connections") return true;
    constexpr std::string_view prefix = "/proxies/";
    if (path.size() > 16 * 1024 || !path.starts_with(prefix)) return false;
    path.remove_prefix(prefix.size());
    const auto slash = path.find('/');
    if (!slash || slash == path.npos) return false;
    const auto name = path.substr(0, slash);
    if (name == "." || name == "..") return false;
    const auto suffix = path.substr(slash);
    if (suffix != "/delay" && !suffix.starts_with("/delay?")) return false;
    for (std::size_t i = 0; i < path.size(); ++i) {
        const unsigned char c = path[i];
        if (c <= 32 || c >= 127 || c == '#' || c == '\\' || (i < slash && c == '?')) return false;
        if (c == '%') {
            if (path.size() - i < 3) return false;
            unsigned value = 0;
            const auto first = path.data() + i + 1;
            const auto [pos, ec] = std::from_chars(first, first + 2, value, 16);
            if (ec != std::errc{} || pos != first + 2 || value < 32 || value == 127) return false;
            i += 2;
        }
    }
    return true;
}

// Incremental parser for one HTTP/1 response on a dedicated Connection: close
// socket. Every byte is charged to a body or metadata budget, including chunk
// extensions and trailers. No redirects, decompression or connection reuse.
class Reply {
    static constexpr std::size_t header_limit = 32 * 1024;
    static constexpr std::size_t metadata_limit = 64 * 1024;
    enum class Stage { status, headers, fixed, until_close, chunk_size, chunk, trailers, done };
    Stage stage_ = Stage::status;
    const std::size_t limit_;
    const bool require_no_content_;
    const Platform::LogSink* log_sink_;
    Status status_;
    std::string wire_, body_;
    std::size_t cursor_ = 0, scan_ = 0, metadata_ = 0, remaining_ = 0;
    bool length_ = false, chunked_ = false, http11_ = false, no_content_ = false;

    static bool same(std::string_view a, std::string_view b) {
        return std::ranges::equal(a, b, [](char c, char expected) {
            return (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c) == expected;
        });
    }
    static bool number(std::string_view value, std::size_t& result, int base) {
        if (value.empty()) return false;
        const auto end = value.data() + value.size();
        const auto [pos, ec] = std::from_chars(value.data(), end, result, base);
        return ec == std::errc{} && pos == end;
    }
    void fail(Error error = Error::invalid_response, std::uint32_t code = 0) {
        status_ = {error, code};
        stage_ = Stage::done;
    }
    void finish() {
        if (cursor_ != wire_.size()) return fail();
        stage_ = Stage::done;
    }
    void status_line(std::string_view line) {
        http11_ = line.starts_with("HTTP/1.1 ");
        if ((!http11_ && !line.starts_with("HTTP/1.0 ")) || line.size() < 12 ||
            (line.size() > 12 && line[12] != ' ')) return fail();
        std::size_t code = 0;
        if (!number(line.substr(9, 3), code, 10) || code < 100 || code > 599) return fail();
        if (code < 200 || code >= 300) {
            const auto error = code == 401 || code == 403 ? Error::controller_auth : Error::controller_http;
            return fail(error, static_cast<std::uint32_t>(code));
        }
        no_content_ = code == 204;
        if (log_sink_ && code != 200) return fail();
        if (require_no_content_ && !no_content_)
            return fail(Error::invalid_response, static_cast<std::uint32_t>(code));
        stage_ = Stage::headers;
    }
    void field(std::string_view line) {
        const auto colon = line.find(':');
        constexpr std::string_view token =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_\x60|~";
        if (colon == line.npos || !colon || line.substr(0, colon).find_first_not_of(token) != line.npos)
            return fail();
        const auto name = line.substr(0, colon);
        auto value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
        if (same(name, "content-length")) {
            if (stage_ == Stage::trailers || length_ || chunked_ ||
                !number(value, remaining_, 10) || remaining_ > limit_) return fail();
            length_ = true;
        } else if (same(name, "transfer-encoding")) {
            if (stage_ == Stage::trailers || length_ || chunked_ || !http11_ || !same(value, "chunked"))
                return fail();
            chunked_ = true;
        } else if (same(name, "content-encoding") && !same(value, "identity")) return fail();
    }
    void line(std::string_view value) {
        if (std::ranges::any_of(value, [](unsigned char c) { return (c < 32 && c != '\t') || c == 127; }))
            return fail();
        if (stage_ == Stage::status) return status_line(value);
        if (stage_ == Stage::chunk_size) {
            auto size = value.substr(0, value.find(';'));
            while (!size.empty() && (size.back() == ' ' || size.back() == '\t')) size.remove_suffix(1);
            if (!number(size, remaining_, 16) || remaining_ > limit_ - body_.size()) return fail();
            stage_ = remaining_ ? Stage::chunk : Stage::trailers;
            return;
        }
        if (!value.empty()) return field(value);
        if (stage_ == Stage::trailers) return finish();
        if (no_content_) {
            if (remaining_ || chunked_) return fail();
            return finish();
        }
        stage_ = chunked_ ? Stage::chunk_size : length_ ? Stage::fixed : Stage::until_close;
    }
    void parse() {
        while (!done()) {
            const auto available = wire_.size() - cursor_;
            if (stage_ == Stage::until_close) {
                if (available > limit_) fail();
                else if (log_sink_ && available) {
                    (*log_sink_)(std::string_view(wire_).substr(cursor_));
                    cursor_ += available;
                }
                return;
            }
            if (stage_ == Stage::fixed || stage_ == Stage::chunk) {
                const bool chunk = stage_ == Stage::chunk;
                if (available < remaining_ + (chunk ? 2u : 0u)) return;
                const auto data = std::string_view(wire_).substr(cursor_, remaining_);
                cursor_ += remaining_;
                if (!chunk) {
                    finish();
                    if (log_sink_ && status_.ok()) (*log_sink_)(data);
                    else if (!log_sink_) body_.append(data);
                    return;
                }
                if (wire_.compare(cursor_, 2, "\r\n") != 0) return fail();
                if (log_sink_) {
                    (*log_sink_)(data);
                    metadata_ = 0; // A fresh per-chunk budget for the endless stream.
                } else body_.append(data);
                cursor_ += 2;
                metadata_ += 2;
                scan_ = cursor_;
                stage_ = Stage::chunk_size;
                continue;
            }
            const auto end = wire_.find('\n', scan_);
            const auto count = end == wire_.npos ? available : end + 1 - cursor_;
            const auto limit = stage_ == Stage::status || stage_ == Stage::headers
                                 ? header_limit : metadata_limit;
            if (count > 8192 || metadata_ + count > limit) return fail();
            if (end == wire_.npos) {
                scan_ = wire_.size();
                return;
            }
            if (count < 2 || wire_[end - 1] != '\r') return fail();
            const auto text = std::string_view(wire_).substr(cursor_, count - 2);
            metadata_ += count;
            scan_ = cursor_ = end + 1;
            line(text);
        }
    }

public:
    explicit Reply(std::string_view path = {}, const Platform::LogSink* log_sink = nullptr,
                   bool require_no_content = false) :
        limit_(path == "/connections" ? connections_limit : body_limit),
        require_no_content_(require_no_content || path == reload_path),
        log_sink_(path == Platform::log_path ? log_sink : nullptr) {}
    bool done() const noexcept { return stage_ == Stage::done; }
    void feed(std::string_view bytes) {
        if (bytes.empty()) return;
        if (done() || bytes.size() > limit_ + metadata_limit - wire_.size()) return fail();
        wire_.append(bytes);
        parse();
        if (log_sink_ && cursor_ && !done()) {
            wire_.erase(0, cursor_);
            scan_ = scan_ > cursor_ ? scan_ - cursor_ : 0;
            cursor_ = 0;
        }
    }
    Result<std::string> take() && {
        // A clean EOF terminates only a response without an explicit frame.
        if (stage_ == Stage::until_close) {
            body_.assign(wire_, cursor_, std::string::npos);
            stage_ = Stage::done;
        }
        if (!done()) fail();
        if (!status_.ok()) return {status_, {}};
        return {{}, std::move(body_)};
    }
};

} // namespace fc::core::http
