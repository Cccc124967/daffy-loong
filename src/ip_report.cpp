#include "ip_report.h"
#include "speed_address.h"
#include <yyjson.h>
#include <future>
#include <memory>

namespace fc::ip {
namespace {
using View = std::string_view;
View trim(View v) {
    constexpr auto ws = " \t\r\n";
    const auto first = v.find_first_not_of(ws);
    return first == v.npos ? View{} : v.substr(first, v.find_last_not_of(ws) - first + 1);
}
std::string text(yyjson_val* object, const char* key) {
    auto value = yyjson_obj_get(object, key);
    if (!yyjson_is_str(value) || yyjson_get_len(value) > 256) return {};
    auto s = trim({yyjson_get_str(value), yyjson_get_len(value)});
    if (std::ranges::any_of(s, [](unsigned char c) { return c < 32 || c == 127; })) return {};
    return std::string(s);
}
std::optional<bool> flag(yyjson_val* object, const char* name) {
    auto v = yyjson_obj_get(object, name);
    if (!yyjson_is_bool(v)) return {};
    return yyjson_get_bool(v);
}
auto json(const Response& r) {
    return std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)>(
        r.ok() && !r.body.empty() && r.body.size() <= 65536 ?
        yyjson_read(r.body.data(), r.body.size(), 0) : nullptr, yyjson_doc_free);
}
std::string trace(const Response& r) {
    if (!r.ok()) return {};
    View lines = r.body;
    std::string found;
    while (!lines.empty()) {
        auto end = lines.find('\n');
        const auto line = trim(lines.substr(0, end));
        if (line.starts_with("ip=")) {
            if (!found.empty() || (found = public_ip(line.substr(3))).empty()) return {};
        }
        if (end == lines.npos) break;
        lines.remove_prefix(end + 1);
    }
    return found;
}
std::string ipip(const Response& r) {
    if (!r.ok() || r.body.size() > 1024) return {};
    auto line = trim(r.body);
    if (line.starts_with("当前 IP")) line = trim(line.substr(View("当前 IP").size()));
    if (line.starts_with("当前IP")) line = trim(line.substr(View("当前IP").size()));
    if (line.starts_with("：")) line = trim(line.substr(View("：").size()));
    if (line.starts_with(':')) line = trim(line.substr(1));
    return public_ip(line.substr(0, line.find_first_not_of("0123456789.")));
}
void geography(Reading& r, yyjson_val* location) {
    if (r.city.empty()) r.city = text(location, "city");
    if (r.country.empty()) r.country = text(location, "country");
    auto iso = text(location, "country_code");
    if (r.iso.empty() && iso.size() == 2 && iso.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == iso.npos)
        r.iso = iso;
}
bool parse_query(Reading& r, const Response& response) {
    auto doc = json(response);
    auto obj = yyjson_doc_get_root(doc.get());
    if (public_ip(text(obj, "ip")) != r.address) return false;
    geography(r, yyjson_obj_get(obj, "location"));
    auto isp = yyjson_obj_get(obj, "isp");
    r.asn = text(isp, "asn");
    r.provider = text(isp, "isp");
    if (r.provider.empty()) r.provider = text(isp, "org");
    auto risk = yyjson_obj_get(obj, "risk");
    r.mobile = flag(risk, "is_mobile").value_or(false);
    r.datacenter = flag(risk, "is_datacenter").value_or(false);
    r.risks = {flag(risk, "is_vpn"), flag(risk, "is_proxy"), flag(risk, "is_tor")};
    auto score = yyjson_obj_get(risk, "risk_score");
    if (yyjson_is_uint(score) && yyjson_get_uint(score) <= 100)
        r.score = 100 - int(yyjson_get_uint(score));
    return r.score >= 0 || r.known() || !r.country.empty() || !r.asn.empty();
}
bool parse_extra(Reading& r, const Response& response) {
    auto doc = json(response);
    auto obj = yyjson_doc_get_root(doc.get());
    if (public_ip(text(obj, "ip")) != r.address || flag(obj, "is_bogon") == true) return false;
    // Anonymous responses are flat. The optional user key unlocks nested
    // registration data and two flags that IPQuery does not publish.
    auto asn = yyjson_obj_get(obj, "asn");
    r.hostname = text(obj, "hostname");
    geography(r, yyjson_obj_get(obj, "location"));
    geography(r, obj);
    r.registered = text(asn, "created");
    r.prefix = text(asn, "route");
    r.kind = text(asn, "type");
    if (r.provider.empty()) r.provider = text(asn, "org");
    if (r.provider.empty()) r.provider = text(obj, "company");
    if (r.asn.empty()) {
        auto number = yyjson_obj_get(asn, "asn");
        if (yyjson_is_uint(number)) r.asn = "AS" + std::to_string(yyjson_get_uint(number));
        else {
            r.asn = text(obj, "asn");
            r.asn = r.asn.substr(0, r.asn.find(' '));
        }
    }
    constexpr const char* fields[]{"is_vpn", "is_proxy", "is_tor", "is_crawler", "is_abuser"};
    for (int i = 0; i < 5; ++i)
        if (!r.risks[i]) r.risks[i] = flag(obj, fields[i]);
    return !r.hostname.empty() || !r.provider.empty() || !r.country.empty() || r.known();
}

std::string upper_ascii(std::string s) {
    for (auto& ch : s) if (ch >= 'a' && ch <= 'z') ch = char(ch - 'a' + 'A');
    return s;
}

DnsSample dns(const Fetch& fetch, std::stop_token stop) {
    DnsSample out;
    bool ambiguous = false;
    auto reply = fetch({"bash.ws", "/id"});
    if (!reply.ok()) return {};
    auto token = trim(reply.body);
    if (token.empty() || token.size() > 63 ||
        token.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != token.npos)
        return {};
    const std::string id(token);
    // Only the selected HTTP proxy resolves these one-time names. A failed
    // TLS handshake is expected for some names. Never retry with local DNS.
    fetch({"ipv4.bash.ws", "/myip/test/" + id, true});
    for (int i = 1; i <= 3 && !stop.stop_requested(); ++i)
        fetch({std::to_string(i) + "." + id + ".bash.ws", "/", true});
    if (stop.stop_requested()) return {};
    auto doc = json(fetch({"bash.ws", "/dnsleak/test/" + id + "?json=2"}));
    auto list = yyjson_doc_get_root(doc.get());
    if (!yyjson_is_arr(list) || yyjson_arr_size(list) > 128) return {};
    size_t i, n;
    yyjson_val* value;
    yyjson_arr_foreach(list, i, n, value) {
        const auto type = text(value, "type");
        if (type == "error") return {};
        if (type != "dns" && type != "ip") continue;
        Resolver entry{public_ip(text(value, "ip")), text(value, "country_name"),
                       text(value, "asn"), upper_ascii(text(value, "country_code"))};
        if (entry.ip.empty()) {
            if (type == "dns") out.incomplete = true;
            continue;
        }
        if (entry.iso.size() != 2 || entry.iso.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") != View::npos ||
            entry.iso == "XX" || entry.iso == "ZZ") entry.iso.clear();
        if (entry.country == "-" || upper_ascii(entry.country) == "UNKNOWN") entry.country.clear();
        if (type == "ip") {
            if (!out.origin.ip.empty() && out.origin.ip != entry.ip) ambiguous = true;
            out.origin = std::move(entry);
        } else if (std::ranges::find(out.resolvers, entry.ip, &Resolver::ip) == out.resolvers.end()) {
            out.resolvers.push_back(std::move(entry));
        }
    }
    if (ambiguous) out.origin = {};
    return out;
}

Service connect(const Fetch& fetch, const char* host) {
    auto r = fetch({host, View(host) == "api.openai.com" ? "/v1/models" : "/", true});
    if (r.status < 200 || r.status >= 600) return {0, 0, r.timed_out};
    return {std::max(0, r.ms), r.status};
}
} // namespace

std::string public_ip(View value) {
    value = trim(value);
    if (value.empty() || value.size() > 45 || value.find('\0') != value.npos) return {};
    const bool v6 = value.find(':') != value.npos;
    const auto family = v6 ? AF_INET6 : AF_INET;
    in6_addr bytes{};
    char literal[INET6_ADDRSTRLEN]{};
    if (inet_pton(family, std::string(value).c_str(), &bytes) != 1 ||
        !inet_ntop(family, &bytes, literal, sizeof(literal)) || !subscription_host(literal)) return {};
    return literal;
}

std::string masked(View address) {
    if (address.empty()) return "—";
    const bool v6 = address.find(':') != address.npos;
    const char sep = v6 ? ':' : '.';
    const auto first = address.find(sep);
    const auto second = first == address.npos ? first : address.find(sep, first + 1);
    if (second == address.npos) return "—";
    return std::string(address.substr(0, second)) + (v6 ? ":…": ".*.*");
}

bool DnsPolicy::contains(View ip) const {
    return !unreadable && std::ranges::find(addresses, ip) != addresses.end();
}
std::string DnsPolicy::lines() const {
    std::string out;
    for (const auto& ip : addresses) {
        if (!out.empty()) out += '\n';
        out += ip;
    }
    return out;
}
std::optional<DnsPolicy> parse_dns_policy(View lines) {
    if (lines.size() > 8192) return {};
    DnsPolicy policy;
    while (!lines.empty()) {
        const auto end = lines.find('\n');
        const auto line = trim(lines.substr(0, end));
        lines.remove_prefix(end == View::npos ? lines.size() : end + 1);
        if (line.empty()) continue;
        auto ip = public_ip(line);
        if (ip.empty()) return {};
        if (!policy.contains(ip)) policy.addresses.push_back(std::move(ip));
        if (policy.addresses.size() > 24) return {};
    }
    return policy;
}
std::optional<bool> Resolver::same_region(const Resolver& other) const {
    if (!iso.empty() && !other.iso.empty()) return iso == other.iso;
    if (!country.empty() && !other.country.empty()) return upper_ascii(country) == upper_ascii(other.country);
    return {};
}
bool DnsSample::comparable() const {
    return !incomplete && !resolvers.empty() && std::ranges::all_of(resolvers, [&](const Resolver& r) {
        return origin.same_region(r).has_value();
    });
}
bool DnsSample::divergent() const {
    return std::ranges::any_of(resolvers, [&](const Resolver& r) {
        return origin.same_region(r) == false;
    });
}
int Reading::dns_hits() const {
    return int(std::ranges::count_if(dns.resolvers, [&](const Resolver& r) { return policy.contains(r.ip); }));
}
bool Reading::dns_checked() const {
    return !policy.unreadable && !policy.addresses.empty() && !dns.resolvers.empty() && !dns.incomplete;
}
std::string_view Reading::dns_status() const {
    if (dns_hits()) return "ip.dns_hit";
    if (policy.unreadable || dns.resolvers.empty() || dns.incomplete) return "ip.dns_unknown";
    return dns_checked() ? "ip.dns_miss" : "ip.dns_unset";
}
std::string_view Reading::dns_explanation() const {
    if (policy.unreadable) return "ip.dns_read_error";
    if (dns_hits()) return "ip.dns_hit_hint";
    if (dns.resolvers.empty() || dns.incomplete) return "ip.dns_missing_hint";
    return dns_checked() ? "ip.dns_miss_hint" : "ip.dns_unset_hint";
}
std::string_view Reading::region_status() const {
    return dns.divergent() ? "ip.mismatch" : dns.comparable() ? "ip.aligned" : "ip.dns_unknown";
}
std::string Reading::source() const {
    if (exits[2] == address && ready()) return "ChatGPT";
    if (exits[1] == address && ready()) return "Cloudflare";
    if (exits[0] == address && ready()) return "IPIP";
    return {};
}
Reading Reading::localized(Language lang) const {
    auto out = *this;
    out.family = !ready() ? "—" : address.find(':') == address.npos ? "IPv4" : "IPv6";
    out.location = country.empty() ? iso : country;
    if (!city.empty() && city != out.location) out.location += (out.location.empty() ? "" : " · ") + city;
    // Only translate exact matches. Do not infer a city from the selected node.
    if (lang == Language::zh && !out.location.empty()) {
        static const auto places = [] {
            std::vector<translations::Entry> items;
            for (const auto& entry : translations::catalog)
                if (entry.key.starts_with("home.place.")) items.push_back(entry);
            return items;
        }();
        const auto match = std::ranges::find(places, out.location, &translations::Entry::en);
        if (match != places.end()) out.location = match->zh;
    }
    out.network = tr(lang, mobile ? "ip.mobile" : datacenter ? "ip.center" : "ip.unknown");
    out.grade = tr(lang, score < 0 ? "ip.verify" : score >= 95 ? "ip.excellent" :
                   score >= 80 ? "ip.low" : score >= 60 ? "ip.caution" : "ip.high");
    for (auto* s : {&out.location, &out.asn, &out.provider, &out.registered, &out.hostname, &out.prefix})
        if (s->empty()) *s = "—";
    return out;
}

Result measure(const Request& job, const Fetch& transport, std::stop_token stop) try {
    Result result;
    auto& r = result.reading;
    const Fetch fetch = [&](const Target& t) -> Response {
        if (stop.stop_requested()) return {};
        try { return transport(t); } catch (...) { return {}; }
    };
    if (job.mode == Mode::lookup) {
        r.address = public_ip(job.address);
        if (r.address.empty()) return {{}, "notice.invalid_ip"};
    }
    // All tasks share a bounded transport deadline. Only the coordinator
    // writes the report, and a cancelled job never publishes partial results.
    std::future<DnsSample> resolvers;
    std::future<Service> chat, api;
    if (job.mode != Mode::lookup) {
        chat = std::async(std::launch::async, connect, std::cref(fetch), "chatgpt.com");
        api = std::async(std::launch::async, connect, std::cref(fetch), "api.openai.com");
    }
    if (job.mode == Mode::exit) {
        resolvers = std::async(std::launch::async, dns, std::cref(fetch), stop);
        auto china = std::async(std::launch::async, [&]{ return ipip(fetch({"myip4.ipip.net", "/"})); });
        auto cf = std::async(std::launch::async, [&]{ return trace(fetch({"www.cloudflare.com", "/cdn-cgi/trace"})); });
        r.exits[2] = trace(fetch({"chatgpt.com", "/cdn-cgi/trace"}));
        r.exits[1] = cf.get();
        r.exits[0] = china.get();
        for (const auto& ip : r.exits) if (!ip.empty()) r.address = ip;
        if (r.address.empty()) result.issue = "ip.partial";
    }
    if (r.ready()) {
        auto extra = std::async(std::launch::async, [&]{ return fetch({"api.ipapi.is", "/?q=" + r.address}); });
        auto query = fetch({"api.ipquery.io", "/" + r.address + "?format=json"});
        bool primary = parse_query(r, query);
        auto more = extra.get();
        bool secondary = parse_extra(r, more);
        if (job.mode == Mode::lookup && !primary && !secondary) return {{}, "ip.unavailable"};
        if (more.status == 401 || more.status == 403) result.issue = "ip.key_error";
        else if (r.score < 0 || (job.mode == Mode::exit && r.exit_count() < 3))
            result.issue = "ip.partial";
    }
    if (resolvers.valid()) {
        r.dns = resolvers.get();
        // Rule routing can send ChatGPT and the DNS test through different
        // exits. Reuse the IP lookup only for the exact same address.
        auto& origin = r.dns.origin;
        if (origin.ip == r.address && origin.region().empty()) {
            origin.iso = r.iso;
            origin.country = r.country;
        }
    }
    if (chat.valid()) {
        r.services = {chat.get(), api.get()};
        if (result.issue.empty() && (!r.expected_responses() || (job.mode == Mode::exit && (r.dns.resolvers.empty() || r.dns.incomplete))))
            result.issue = "ip.partial";
    }
    if (stop.stop_requested()) return {};
    // The three IP echo services are independent of DNS and HTTPS. Keep
    // evidence from either even if all echo providers fail.
    if (job.mode == Mode::exit && !r.ready() && r.dns.resolvers.empty() &&
        !std::ranges::any_of(r.services, [](const Service& s) { return s.replied() || s.timed_out; }))
        return {{}, "ip.unavailable"};
    result.success = true;
    return result;
} catch (...) {
    return {{}, "ip.unavailable"};
}

} // namespace fc::ip
