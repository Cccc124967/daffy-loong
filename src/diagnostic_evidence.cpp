#include "diagnostic_evidence.h"
#include "ip_report.h"
#include "speed_address.h"
#include <algorithm>
#include <charconv>
#include <array>

namespace fc::diag {
namespace {
using Text = std::string_view;
char lower(char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; }
bool same(Text a, Text b) {
    return std::ranges::equal(a, b, [](char x, char y) { return lower(x) == lower(y); });
}
bool number(Text value, int& out, int maximum) {
    if (value.empty() || value.front() == '-') return false;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, out);
    return result.ec == std::errc{} && result.ptr == end && out >= 0 && out <= maximum;
}

bool tunnel(Path path) { return path == Path::tun4 || path == Path::tun6; }

// The TUN interface and Fake-IP destination may be private. Only the
// provider's echo must be public, and its family can differ from the socket.
std::string tunnel_literal(Text value, Path path) {
    if (!tunnel(path) || value.empty() || value.size() >= INET6_ADDRSTRLEN ||
        value.find_first_not_of("0123456789abcdefABCDEF.:") != value.npos) return {};
    const int family = path == Path::tun4 ? AF_INET : AF_INET6;
    in6_addr bytes{};
    if (inet_pton(family, std::string(value).c_str(), &bytes) != 1) return {};
    if (family == AF_INET) {
        const auto first = bytes.s6_addr[0];
        if (!first || first == 127 || first >= 224) return {};
    } else if (IN6_IS_ADDR_UNSPECIFIED(&bytes) || IN6_IS_ADDR_LOOPBACK(&bytes) ||
               IN6_IS_ADDR_V4MAPPED(&bytes) || IN6_IS_ADDR_MULTICAST(&bytes)) return {};
    char literal[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(family, &bytes, literal, sizeof(literal))) return {};
    return literal;
}

// Accept exactly one bounded ASCII record. Never propagate arbitrary output
// (even on errors) into a label, error code, or log.
bool decode(Text line, Path path, View& out, std::string& source, std::string& peer) {
    if (line.empty() || line.size() > 192 || !line.ends_with('\n')) return false;
    line.remove_suffix(1);
    if (line.ends_with('\r')) line.remove_suffix(1);
    if (std::ranges::any_of(line, [](unsigned char c) { return c < 32 || c > 126; })) return false;
    const bool sockets = line.starts_with("DL2 ");
    const unsigned count = sockets ? 8 : 6;
    std::array<Text, 8> parts{};
    for (unsigned i = 0; i < count; ++i) {
        const auto pos = line.find(' ');
        parts[i] = line.substr(0, pos);
        if (parts[i].empty() || (pos == Text::npos) != (i + 1 == count)) return false;
        line.remove_prefix(pos == Text::npos ? line.size() : pos + 1);
    }
    if ((!sockets && parts[0] != "DL1") || !number(parts[1], out.source_port, 65535) ||
        !number(parts[2], out.http, 599) || (out.http && out.http < 100) ||
        !number(parts[3], out.ms, 120000)) return false;
    if (!sockets) {
        // A helper may report an early startup error before reading the job.
        if (path != Path::mixed && out.source_port) return false;
    } else if (path == Path::mixed) return false;
    else if (!out.source_port) {
        if (parts[6] != "-" || parts[7] != "-") return false;
    } else if (path == Path::system) {
        if (parts[6] != "127.0.0.1" || parts[7] != "127.0.0.1") return false;
    } else {
        source = tunnel_literal(parts[6], path);
        peer = tunnel_literal(parts[7], path);
        if (source.empty() || peer.empty()) return false;
    }
    if (parts[5] == "ok") {
        out.address = ip::public_ip(parts[4]);
        if (out.address.empty() || out.http != 200 || !out.source_port) return false;
        out.masked_address = ip::masked(out.address);
    } else {
        if (parts[4] != "-") return false;
        if (parts[5] == "owner") out.issue = "diag.error.owner";
        else if (parts[5] == "system" && path == Path::system) out.issue = "diag.error.system";
        else if (parts[5] == "family" && tunnel(path)) out.issue = "diag.error.family";
        else if (parts[5] == "timeout") out.issue = "diag.error.timeout";
        else if (parts[5] == "invalid") out.issue = "diag.error.echo";
        else if (parts[5] == "error") out.issue = "diag.error.request";
        else return false;
    }
    return true;
}
} // namespace

bool Row::matches(Text search) const {
    if (search.empty()) return true;
    const auto contains = [search](Text s) {
        return std::search(s.begin(), s.end(), search.begin(), search.end(),
                           [](char x, char y) { return lower(x) == lower(y); }) != s.end();
    };
    return contains(process) || contains(host) || contains(rule) || contains(chain) || contains(configured) || contains(inbound) ||
           contains(network) || contains(std::to_string(source_port)) || contains(std::to_string(destination_port));
}

std::vector<Row> View::filtered(Text search) const {
    std::vector<Row> selected;
    for (const auto& r : rows) if (r.matches(search)) selected.push_back(r);
    return selected;
}

Row display(const core::TraceRow& r) {
    Row out{r.id, r.host, r.process, r.network, r.inbound, r.rule, {}, r.source_port, r.destination_port};
    if (!r.chains.empty()) out.outbound = r.chains.front();
    if (!r.payload.empty()) out.rule += (out.rule.empty() ? "" : " · ") + r.payload;
    for (const auto& item : r.chains) {
        if (!out.chain.empty()) out.chain += " ← ";
        out.chain += item;
    }
    return out;
}

bool current(const core::TraceFrame& frame, const SpeedRoute& route, Clock::time_point now) {
    return route.pid && route.port && route.instance && route.applied &&
           frame.valid && frame.instance == route.instance && frame.applied == route.applied &&
           frame.sampled <= now && now - frame.sampled <= std::chrono::seconds(2);
}

void Evidence::observe(const core::TraceFrame& frame, Clock::time_point now) {
    if (site < 0 || site > 1 || !current(frame, route, now) || frame.sampled < started) return;
    if (frame.truncated) { incomplete = true; return; }
    for (const auto& r : frame.rows) {
        if (!r.source_port || r.destination_port != 443 ||
            !same(r.network, "tcp") || r.id.empty()) continue;
        // Without DNS interception or sniffing a TUN row may only have
        // destinationIP. Require the child's actual remote endpoint below.
        if (!same(r.host, hosts[site]) && tunnel_literal(r.host, path).empty()) continue;
        if (!r.process.empty() && !same(r.process, "daffy-probe") && !same(r.process, "daffy-probe.exe")) continue;
        std::string source;
        if (tunnel(path)) {
            if (!same(r.inbound, "tun")) continue;
            source = tunnel_literal(r.source_ip, path);
            if (source.empty()) continue;
        } else if ((r.source_ip != "127.0.0.1" && r.source_ip != "::ffff:127.0.0.1") ||
                   !(same(r.inbound,"https") || same(r.inbound,"http") || same(r.inbound,"httpconnect"))) continue;
        const auto it = std::ranges::find_if(candidates, [&](const Candidate& c){ return c.row.id == r.id; });
        if (it != candidates.end()) {
            const auto updated = display(r);
            if (it->source != source || it->row.source_port != r.source_port || !same(it->row.host, r.host) ||
                it->row.chain != updated.chain || it->row.rule != updated.rule)
                incomplete = true;
            continue;
        }
        if (candidates.size() >= 64) { incomplete = true; return; }
        candidates.push_back({display(r), std::move(source)});
    }
}

View Evidence::finish(Text line) const {
    View result;
    std::string source, peer;
    if (!decode(line, path, result, source, peer)) {
        result = {};
        result.issue = "diag.error.protocol";
    }
    result.site = site;
    result.path = path;
    result.has_result = true;
    if (site < 0 || site > 1 || incomplete || !result.source_port || result.issue == "diag.error.owner" ||
        result.issue == "diag.error.system" || result.issue == "diag.error.family") return result;
    const Row* found = nullptr;
    for (const auto& candidate : candidates) {
        if (candidate.row.source_port != result.source_port || candidate.source != source) continue;
        if (!same(candidate.row.host, hosts[site]) &&
            (peer.empty() || tunnel_literal(candidate.row.host, path) != peer)) continue;
        if (found) return result;
        found = &candidate.row;
    }
    if (found) {
        result.match = *found;
        result.associated = true;
    }
    return result;
}
} // namespace fc::diag
