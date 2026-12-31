#pragma once

#include "feed_rows.h"
#include "platform_text.h"
#include "yaml_import.h"
#include <utility>

namespace fc::feed::detail {
using View = std::string_view;
struct Unavailable {};
struct UnsupportedTransport : Unavailable {};

// Emit values as quoted YAML, including numeric-looking passwords. A node
// may contain arbitrary strings such as PEMs, header values or URL paths.
inline std::string quote(View text) {
    if (!platform_text::utf8(text))
        throw Unavailable{};
    std::string out = "\"";
    constexpr char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = text[i];
        if (c < 32 || c == 127) {
            out += "\\x";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else if (c == 0xc2 && text.substr(i, 2) == "\xc2\x85") {
            out += "\\N";
            ++i;
        } else if (c == 0xe2 && (text.substr(i, 3) == "\xe2\x80\xa8" || text.substr(i, 3) == "\xe2\x80\xa9")) {
            out += text[i+2] == '\xa8' ? "\\L" : "\\P";
            i += 2;
        } else {
            if (c == '"' || c == '\\') out += '\\';
            out += char(c);
        }
    }
    out += '"';
    return out;
}

struct Mapping {
    std::string body = "{";
    void put(View key, View encoded) {
        if (body.size() > 1) body += ", ";
        body += quote(key);
        body += ": ";
        body += encoded;
        if (body.size() > mihomo::max_import_bytes) throw Unavailable{};
    }
    void text(View key, View value) { put(key, quote(value)); }
    void option(View key, View value) { if (!value.empty()) text(key, value); }
    void flag(View key, bool value) { put(key, value ? "true" : "false"); }
    std::string finish() { body += '}'; return std::move(body); }
};

std::string type_of(View protocol);
void transport(Mapping& out, View network, View host, View path, View service);
void link_options(Mapping& out, View protocol, const Share& link);

} // namespace fc::feed::detail
