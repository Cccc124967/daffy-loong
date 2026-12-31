#include "feed_rows.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include "platform_text.h"
#include "feed_link_options.h"
#include "yaml_tree.h"
#include <yyjson.h>

#include <algorithm>
#include <charconv>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>

namespace fc::feed {
namespace {
using View = std::string_view;
using mihomo::detail::Item;
constexpr std::size_t max_nodes = 2048;
constexpr std::size_t max_link = 65536;
struct Limit {};
struct Invalid {};

View trim(View s) {
    constexpr View whitespace = " \r\n\t";
    const auto first = s.find_first_not_of(whitespace);
    if (first == s.npos) return {};
    return s.substr(first, s.find_last_not_of(whitespace) - first + 1);
}

std::string lower(View text) {
    std::string out(text);
    for (auto& c : out) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return out;
}

bool clean(View value) {
    if (value.empty() || std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c == 127; }))
        return false;
    return platform_text::utf8(value);
}

bool valid_host(View host) {
    if (host.size() > 253 || !clean(host)) return false;
    if (host.find(':') != host.npos || host.find_first_not_of("0123456789.") == host.npos) {
        in6_addr ip{};
        return inet_pton(host.find(':') == host.npos ? AF_INET : AF_INET6, std::string(host).c_str(), &ip) == 1;
    }
    while (!host.empty()) {
        const auto label = host.substr(0, host.find('.'));
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        for (unsigned char c : label)
            if (c < 128 && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                !(c >= '0' && c <= '9') && c != '-') return false;
        host.remove_prefix(std::min(label.size() + 1, host.size()));
    }
    return true;
}

int port_number(View value) {
    if (value.empty() || value.size() > 5) return 0;
    int n = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, n);
    return parsed.ec == std::errc{} && parsed.ptr == end && n > 0 && n <= 65535 ? n : 0;
}

// Flags embedded in a label take precedence over a city name or short code.
// This is only a display hint. It never triggers an IP lookup.
std::string region(View name) {
    constexpr View indicator = "\xf0\x9f\x87";
    const auto flag = [](unsigned char c) { return c >= 0xa6 && c <= 0xbf; };
    for (std::size_t i = 0; i + 8 <= name.size(); ++i) {
        if (name.substr(i, 3) == indicator && name.substr(i + 4, 3) == indicator &&
            flag(name[i + 3]) && flag(name[i + 7])) {
            auto letter = [](unsigned char c) { return char('A' + c - 0xa6); };
            return {letter(name[i + 3]), letter(name[i + 7])};
        }
    }
    static constexpr struct { View code, local, english; } places[] {
        {"HK","香港","hong kong"}, {"TW","台湾","taiwan"}, {"TW","台北","taipei"},
        {"TW","臺灣","taiwan"}, {"TW","台灣","taipei"}, {"HK","香港","hongkong"},
        {"JP","日本","japan"}, {"JP","东京","tokyo"}, {"JP","大阪","osaka"},
        {"SG","新加坡","singapore"}, {"KR","韩国","korea"}, {"KR","首尔","seoul"},
        {"US","美国","united states"}, {"US","洛杉矶","los angeles"}, {"US","纽约","new york"},
        {"US","美國","seattle"}, {"JP","東京","tokyo"}, {"KR","韓國","seoul"},
        {"GB","英国","united kingdom"}, {"GB","伦敦","london"}, {"DE","德国","germany"},
        {"FR","巴黎","paris"}, {"DE","法兰克福","frankfurt"}, {"NL","阿姆斯特丹","amsterdam"},
        {"CA","多伦多","toronto"}, {"CA","温哥华","vancouver"}, {"CH","苏黎世","zurich"},
        {"US","西雅图","seattle"}, {"US","圣何塞","san jose"}, {"US","旧金山","san francisco"},
        {"MY","吉隆坡","kuala lumpur"}, {"TH","曼谷","bangkok"}, {"AU","悉尼","sydney"},
        {"AU","墨尔本","melbourne"}, {"NZ","奥克兰","auckland"}, {"SG","狮城","singapore"},
        {"TR","伊斯坦布尔","istanbul"}, {"AE","迪拜","dubai"}, {"ES","马德里","madrid"},
        {"IT","米兰","milan"}, {"FI","赫尔辛基","helsinki"}, {"SE","斯德哥尔摩","stockholm"},
        {"FR","法国","france"}, {"NL","荷兰","netherlands"}, {"CA","加拿大","canada"},
        {"AU","澳大利亚","australia"}, {"AU","澳洲","sydney"}, {"MY","马来西亚","malaysia"},
        {"TH","泰国","thailand"}, {"VN","越南","vietnam"}, {"ID","印度尼西亚","indonesia"},
        {"IN","印度","india"}, {"TR","土耳其","turkey"}, {"BR","巴西","brazil"},
        {"RU","俄罗斯","russia"}, {"MO","澳门","macau"}, {"CN","中国","china"}
    };
    auto text = lower(name);
    for (const auto& p : places)
        if (name.find(p.local) != name.npos || text.find(p.english) != text.npos) return std::string(p.code);
    constexpr View codes = " AU AE BR CA CH CN DE ES FI FR GB HK ID IN IT JP KR MO MY NL NZ PH RU SE SG TH TR TW US VN ZA ";
    for (char& c : text) c = c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : ' ';
    for (View rest = text; !(rest = trim(rest)).empty();) {
        const auto word = rest.substr(0, rest.find(' '));
        if (word == "USA") return "US";
        if (word == "UK") return "GB";
        if (word.size() == 2 && codes.find(" " + std::string(word) + " ") != codes.npos) return std::string(word);
        rest.remove_prefix(word.size());
    }
    return "ZZ";
}

using Candidate = std::optional<ParsedNode>;
Candidate node(View name, View type, View host, int port, View network, bool tcp = true) {
    if (port < 1 || port > 65535 || type.size() > 32 || network.size() > 32 ||
        host.size() > 255 || name.size() > 256) return {};
    if (host.starts_with('[') && host.ends_with(']') && host.find(':') != host.npos)
        host = host.substr(1, host.size() - 2);
    if (!valid_host(host)) return {};
    static constexpr struct { View key, label; bool stream; } protocols[]{
        {"ss","Shadowsocks",true}, {"shadowsocks","Shadowsocks",true}, {"ssr","ShadowsocksR",true},
        {"vmess","VMess",true}, {"vless","VLESS",true}, {"trojan","Trojan",true},
        {"socks5","SOCKS5",true}, {"socks","SOCKS5",true}, {"http","HTTP",true}, {"https","HTTPS",true},
        {"anytls","AnyTLS",true}, {"snell","Snell",true}, {"mieru","Mieru",true}, {"ssh","SSH",true},
        {"hysteria","Hysteria",false}, {"hysteria2","Hysteria2",false}, {"hy2","Hysteria2",false},
        {"tuic","TUIC",false}, {"wireguard","WireGuard",false}, {"wg","WireGuard",false}
    };
    const auto key = lower(type);
    const auto* protocol = std::ranges::find_if(protocols, [&](const auto& p) { return p.key == key; });
    if (protocol == std::end(protocols)) return {};
    const auto transport = lower(network);
    tcp = tcp && protocol->stream && transport != "udp" && transport != "quic" &&
          transport != "kcp" && transport != "mkcp" && transport != "h3";
    name = trim(name);
    if (name.find("://") != name.npos || (!name.empty() && !clean(name))) return {};
    std::string label(name);
    if (label.empty()) {
        label = std::string(protocol->label) + " ";
        label += host.find(':') == host.npos ? std::string(host) : "[" + std::string(host) + "]";
        label += ":" + std::to_string(port);
    }
    return ParsedNode{std::move(label), region(name), std::string(protocol->label), std::string(host), port, tcp};
}

void append(ParsedFeed& feed, Candidate candidate, const detail::Visitor& visitor, const detail::Row& row) {
    if (!candidate) { ++feed.skipped; return; }
    if (visitor) visitor(int(feed.nodes.size()), *candidate, row);
    feed.nodes.push_back(std::move(*candidate));
}

// Follow only the fields used below. The shared reader already rejects cycles
// and duplicate keys. Also cap repeated work through nested alias/merge chains.
class Projection {
    std::map<int, const Item*> anchors;
    std::size_t budget = 8 * 1024 * 1024;
    void index(const Item& n) {
        if (n.anchor_id) anchors.emplace(n.anchor_id, &n);
        for (const auto& child : n.children) index(child);
    }
    const Item& resolve(const Item& n) const {
        if (!n.reference) return n;
        const auto it = anchors.find(n.reference);
        if (it == anchors.end()) throw Invalid{};
        return *it->second;
    }
    const Item* get(const Item& entry, View key, int depth = 0) {
        const auto& map = resolve(entry);
        if (depth > 48 || budget <= map.children.size()) throw Limit{};
        budget -= map.children.size() + 1;
        if (map.kind != YAML_MAPPING_START_EVENT) return nullptr;
        if (const auto* item = map.find(key)) return &resolve(*item);
        const auto* from = map.find("<<");
        if (!from || !from->merge) return nullptr;
        const auto& source = resolve(*from);
        if (source.kind != YAML_SEQUENCE_START_EVENT) return get(source, key, depth + 1);
        for (const auto& alias : source.children)
            if (const auto* item = get(alias, key, depth + 1)) return item;
        return nullptr;
    }
    View field(const Item& row, View key) {
        const auto* item = get(row, key);
        if (!item || item->kind != YAML_SCALAR_EVENT) return {};
        return item->text;
    }
public:
    ParsedFeed read(const Item& root, const detail::Visitor& visitor) {
        index(root);
        const auto* list = root.kind == YAML_SEQUENCE_START_EVENT ? &root : get(root, "proxies");
        if (!list || list->kind != YAML_SEQUENCE_START_EVENT) throw Invalid{};
        if (list->children.size() > max_nodes) throw Limit{};
        ParsedFeed feed;
        for (const auto& row : list->children) {
            auto type = field(row, "type");
            if (type == "http" && field(row, "tls") == "true") type = "https";
            auto network = field(row, "network");
            if (network.empty()) network = field(row, "transport");
            if (const auto* plugin = get(row, "plugin-opts"); plugin && field(*plugin, "mode") == "quic")
                network = "quic";
            const auto name = field(row, "name");
            if (name.size() > 256 || trim(name).empty()) { ++feed.skipped; continue; }
            append(feed, node(name, type, field(row, "server"), port_number(field(row, "port")),
                              network, field(row, "tcp") != "false"), visitor, {&row, &anchors});
        }
        return feed;
    }
};

} // namespace
namespace detail {

// Accept the standard and URL-safe alphabets, with optional padding. Do not
// let permissive decoders turn a random response or HTML into a second feed.
std::string base64(View encoded) {
    std::string out;
    out.reserve(encoded.size() / 4 * 3);
    unsigned buffer = 0;
    int bits = 0, padding = 0;
    for (const unsigned char ch : encoded) {
        if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        if (ch == '=') {
            if (++padding > 2) return {};
            continue;
        }
        if (padding) return {};
        const int n = ch >= 'A' && ch <= 'Z' ? ch - 'A' :
                      ch >= 'a' && ch <= 'z' ? ch - 'a' + 26 :
                      ch >= '0' && ch <= '9' ? ch - '0' + 52 :
                      ch == '+' || ch == '-' ? 62 : ch == '/' || ch == '_' ? 63 : -1;
        if (n < 0) return {};
        buffer = (buffer << 6) | unsigned(n);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(char((buffer >> bits) & 255));
        }
    }
    if (bits == 6 || (padding && 2 * padding != bits) || (buffer & ((1u << bits) - 1))) return {};
    return out;
}

std::string unescape(View raw) {
    std::string out;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '%') {
            if (raw.size() - i < 3) return {};
            const auto* first = raw.data() + i + 1;
            unsigned char c = 0;
            const auto result = std::from_chars(first, first + 2, c, 16);
            if (result.ec != std::errc{} || result.ptr != first + 2) return {};
            out.push_back(char(c));
            i += 2;
        } else out.push_back(raw[i]);
    }
    return out;
}

View parameter(View query, View key) {
    while (!query.empty()) {
        const auto field = query.substr(0, query.find('&'));
        if (field.size() > key.size() && field.starts_with(key) && field[key.size()] == '=')
            return field.substr(key.size() + 1);
        query.remove_prefix(std::min(field.size() + 1, query.size()));
    }
    return {};
}

#include "route_links.inl"

// Exercise the runtime converter without storing credentials in the public
// projection or an error. Use the same check for old duplicate-slot migration.
View link_problem(View protocol, const Share& link) {
    Mapping options;
    View error;
    try {
        link_options(options, protocol, link);
    } catch (const UnsupportedTransport&) {
        error = "feed.unsupportedTransport";
    } catch (const Unavailable&) {
        error = "feed.invalid";
    }
    platform_text::wipe(options.body.data(), options.body.size());
    return error;
}

} // namespace detail
namespace {
using detail::base64;
using detail::parameter;
using detail::unescape;

// Strict JSON permits escaped surrogate pairs in emoji display names.
Candidate vmess(View json, View fragment) {
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> document(
        yyjson_read(json.data(), json.size(), YYJSON_READ_NOFLAG), yyjson_doc_free);
    auto* obj = yyjson_doc_get_root(document.get());
    if (!yyjson_is_obj(obj) || yyjson_obj_size(obj) > 256) return {};
    auto text = [](yyjson_val* value) -> View {
        if (!yyjson_is_str(value)) return {};
        return {yyjson_get_str(value), yyjson_get_len(value)};
    };
    std::set<View> keys;
    yyjson_val *key, *value;
    std::size_t i, count;
    yyjson_obj_foreach(obj, i, count, key, value)
        if (!keys.insert(text(key)).second) return {};
    auto* number = yyjson_obj_get(obj, "port");
    const int port = yyjson_is_uint(number) && yyjson_get_uint(number) <= 65535
        ? int(yyjson_get_uint(number)) : port_number(text(number));
    return node(fragment.empty() ? text(yyjson_obj_get(obj, "ps")) : fragment, "vmess",
                text(yyjson_obj_get(obj, "add")), port, text(yyjson_obj_get(obj, "net")));
}

Candidate ssr(View encoded) {
    const auto bytes = base64(encoded);
    View source = bytes;
    const auto query = source.find("/?");
    const auto name = query == source.npos ? std::string{} :
        base64(unescape(parameter(source.substr(query + 2), "remarks")));
    source = source.substr(0, query);
    // server:port:protocol:method:obfs:password, split from the right for IPv6.
    for (int i = 0; i < 4; ++i) {
        const auto last = source.rfind(':');
        if (last == source.npos || last + 1 == source.size()) return {};
        source = source.substr(0, last);
    }
    const auto colon = source.rfind(':');
    if (colon == source.npos) return {};
    return node(name, "ssr", source.substr(0, colon), port_number(source.substr(colon + 1)), {});
}

#include "feed_special_links.inl"

Candidate share(View line, detail::Share& link, std::string& decoded, bool legacy_links) {
    const auto scheme = line.find("://");
    if (!scheme || scheme > 24 || line.size() > max_link) return {};
    const auto type = lower(line.substr(0, scheme));
    auto body = line.substr(scheme + 3);
    if (type == "ssr") {
        link.ssr = body;
        return ssr(body);
    }
    const auto hash = body.find('#');
    const auto name = hash == body.npos ? std::string{} : unescape(body.substr(hash + 1));
    if (hash != body.npos && hash + 1 < body.size() && name.empty()) return {};
    body = body.substr(0, hash);
    const auto sep = body.find('?');
    const auto query = sep == body.npos ? View{} : body.substr(sep + 1);
    body = body.substr(0, sep);
    link.query = query;
    if ((type == "ss" || type == "vmess") && body.find('@') == body.npos) {
        decoded = base64(unescape(body));
        link.legacy = true;
        body = trim(decoded);
        if (body.empty()) return {};
        if (type == "vmess" && body.starts_with('{')) {
            link.vmess_json = body;
            return vmess(body, name);
        }
    }
    const auto at = body.rfind('@');
    // A bare website URL, subscription URL or captive portal is not a proxy.
    if (!at || (at == body.npos && type != "socks5" && type != "socks")) return {};
    if (at != body.npos) link.userinfo = body.substr(0, at);
    auto authority = at == body.npos ? body : body.substr(at + 1);
    if (authority.ends_with('/')) authority.remove_suffix(1);
    if (type == "wg" || type == "wireguard" || type == "mieru" || type == "mierus") {
        auto item = special_link(type, name, authority, link);
        // Snapshots with the old projection must retain their row numbers
        // until the provider is refreshed. Unsupported rows still fail closed.
        if (!legacy_links) return item;
    }
    const auto colon = authority.rfind(':');
    if (colon == authority.npos) return {};
    auto network = parameter(query, "type");
    if (network.empty()) network = parameter(query, "network");
    if (network.empty()) network = parameter(query, "transport");
    if (type == "ss") {
        const auto plugin = unescape(parameter(query, "plugin"));
        if (plugin.find("mode=quic") != plugin.npos) network = "quic";
    }
    return node(name, type, unescape(authority.substr(0, colon)),
                port_number(authority.substr(colon + 1)), unescape(network));
}

View next_line(View& bytes) {
    const auto line = bytes.substr(0, bytes.find('\n'));
    bytes.remove_prefix(std::min(line.size() + 1, bytes.size()));
    return trim(line);
}

// Stored ordinals count every link accepted by the writer. Inspecting an
// old file keeps those ordinals; importing a new file excludes bad options.
struct LinkPolicy {
    bool legacy_links = false;
    bool validate = false;
    std::vector<bool>* rejected = nullptr;
    std::string* compact = nullptr;
};

ParsedFeed parse_document(View bytes, const detail::Visitor& visitor, LinkPolicy policy) {
    if (bytes.starts_with("\xef\xbb\xbf")) bytes.remove_prefix(3);
    if (bytes.find('\0') != bytes.npos) throw Invalid{};
    View rest = bytes;
    ParsedFeed feed;
    std::size_t total = 0;
    bool filtered = false;
    std::vector<View> accepted;
    while (!rest.empty()) {
        const auto line = next_line(rest);
        if (line.empty() || line.front() == '#') continue;
        if (!total) {
            // Inspect only the first record. A Clash file may itself contain
            // many URLs in unrelated fields which must never be imported.
            const auto sep = line.find("://");
            if (!sep || sep > 24 || line.substr(0, sep).find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-") != View::npos) {
                if (policy.rejected) return {}; // Native YAML never uses the share-link converter.
                return Projection{}.read(mihomo::detail::Reader(bytes).parse(), visitor);
            }
        }
        if (++total > max_nodes) throw Limit{};
        // Some link fields point into decoded bytes. Keep them alive until
        // the visitor has consumed this record, never in ParsedFeed.
        std::string decoded;
        detail::Row row;
        auto candidate = share(line, row.link, decoded, policy.legacy_links);
        if (candidate && policy.validate) {
            auto error = detail::link_problem(candidate->protocol, row.link);
            if (policy.rejected) {
                policy.rejected->push_back(!error.empty());
            } else if (!error.empty()) {
                if (feed.error.empty() || error != "feed.invalid") feed.error = error;
                filtered = true;
                candidate.reset();
            } else if (policy.compact) accepted.push_back(line);
        }
        if (!candidate) {
            auto scheme = lower(line.substr(0, std::min<std::size_t>(line.find("://"), 24)));
            if (scheme == "wg" || scheme == "wireguard") feed.error = "feed.invalidWg";
            if (scheme == "mieru" || scheme == "mierus") feed.error = "feed.invalidMieru";
        }
        append(feed, std::move(candidate), visitor, row);
    }
    // The v2 reader also counts the newly rejected rows. Only when that
    // count differs, cache the accepted original links in their input order.
    // These views still point into the live input or decoded Base64 document.
    if (filtered && policy.compact) {
        for (const auto line : accepted) {
            if (!policy.compact->empty()) *policy.compact += '\n';
            *policy.compact += line;
        }
    }
    return feed;
}

ParsedFeed parse_impl(View bytes, const detail::Visitor& visitor, LinkPolicy policy) {
    try {
        if (bytes.size() > mihomo::max_import_bytes) throw Limit{};
        if (bytes.starts_with("\xef\xbb\xbf")) bytes.remove_prefix(3);
        if (trim(bytes).empty()) return {{}, 0, "feed.empty"};
        std::string decoded;
        if (bytes.find(':') == bytes.npos) {
            decoded = base64(bytes);
            if (decoded.empty()) throw Invalid{};
            bytes = decoded;
        }
        auto feed = parse_document(bytes, visitor, policy);
        if (!feed.nodes.empty()) feed.error.clear();
        else if (feed.error.empty()) feed.error = feed.skipped ? "feed.invalid" : "feed.empty";
        return feed;
    } catch (const Limit&) {
        return {{}, 0, "feed.limit"};
    } catch (const std::bad_alloc&) {
        return {{}, 0, "feed.limit"};
    } catch (const mihomo::detail::Invalid&) {
        return {{}, 0, "feed.invalid"};
    } catch (const Invalid&) {
        return {{}, 0, "feed.invalid"};
    }
}

} // namespace

ParsedFeed detail::visit(std::string_view bytes, const Visitor& visitor, bool legacy_links) {
    return parse_impl(bytes, visitor, {.legacy_links = legacy_links});
}

std::vector<bool> detail::rejected_links(std::string_view bytes, bool legacy_links) {
    std::vector<bool> rejected;
    auto result = parse_impl(bytes, {}, {.legacy_links = legacy_links, .validate = true, .rejected = &rejected});
    if (!result.error.empty()) rejected.clear();
    return rejected;
}

ParsedFeed detail::parse_for_cache(std::string& body) {
    std::string compact;
    auto result = parse_impl(body, {}, {.validate = true, .compact = &compact});
    if (result.error.empty() && !compact.empty()) {
        platform_text::wipe(body.data(), body.size());
        body = std::move(compact);
    }
    return result;
}

ParsedFeed parse(std::string_view bytes) {
    return parse_impl(bytes, {}, {.validate = true});
}

} // namespace fc::feed
