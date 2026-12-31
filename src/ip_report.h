#pragma once
#include "i18n.h"
#include "speed.h"
#include <array>
#include <optional>
#include <string_view>

namespace fc::ip {

enum class Mode { exit, lookup, connectivity };
struct Request {
    Mode mode = Mode::exit;
    std::string address;
    int timeout_ms = 5000;
    std::optional<SpeedRoute> route;
    bool operator==(const Request&) const = default;
};

struct Response {
    int status = 0, ms = 0;
    std::string body;
    bool timed_out = false;
    bool ok() const { return status == 200; }
};
struct Target {
    std::string host, path;
    bool headers_only = false;
};
using Fetch = std::function<Response(const Target&)>;

struct Service {
    int ms = 0, status = 0;
    bool timed_out = false;
    bool operator==(const Service&) const = default;
    // A proxy challenge and upstream errors may originate at a gateway.
    // Even an HTTP success does not establish account or model access.
    bool replied() const { return status >= 200 && status < 600; }
    bool reached() const { return replied() && status != 407 && status < 500; }
    bool success() const { return status >= 200 && status < 300; }
    std::string label() const { return replied() ? "HTTP " + std::to_string(status) : "—"; }
    std::string_view outcome_key() const {
        if (!replied()) return timed_out ? "ip.ai_timeout" : "ip.failed";
        if (success()) return "ip.ai_reply";
        if (status < 400) return "ip.ai_redirect";
        if (status == 401) return "ip.ai_auth";
        if (status == 403 || status == 451) return "ip.ai_restricted";
        if (status == 407) return "ip.ai_proxy_auth";
        if (status == 408) return "ip.ai_request_timeout";
        if (status == 429) return "ip.ai_rate";
        if (status < 500) return "ip.ai_request_error";
        if (status == 502 || status == 504) return "ip.ai_gateway";
        if (status == 503) return "ip.ai_unavailable";
        return "ip.ai_server_error";
    }
};

// Only canonical literal addresses are accepted. This local policy never
// travels in a Request or in any provider URL.
struct DnsPolicy {
    std::vector<std::string> addresses;
    bool unreadable = false;
    bool operator==(const DnsPolicy&) const = default;
    bool contains(std::string_view ip) const;
    std::string lines() const;
};
std::optional<DnsPolicy> parse_dns_policy(std::string_view text);
DnsPolicy load_dns_policy();
bool save_sources(std::string_view new_key, const DnsPolicy& policy);

struct Resolver {
    std::string ip, country, network, iso;
    std::string region() const { return country.empty() ? iso : country; }
    std::optional<bool> same_region(const Resolver& other) const;
    bool operator==(const Resolver&) const = default;
};

struct DnsSample {
    Resolver origin;
    std::vector<Resolver> resolvers;
    bool incomplete = false;
    bool operator==(const DnsSample&) const = default;
    bool comparable() const;
    bool divergent() const;
};

struct Reading {
    std::array<std::string, 3> exits;
    std::array<Service, 2> services;
    DnsSample dns;
    DnsPolicy policy;
    std::string address, country, city, iso, asn, provider, registered, hostname, prefix;
    std::string location, network, kind, family, grade;
    int score = -1;
    bool mobile = false, datacenter = false;
    std::array<std::optional<bool>, 5> risks;
    bool operator==(const Reading&) const = default;
    bool ready() const { return !address.empty(); }
    int risk_hits() const { return int(std::count(risks.begin(), risks.end(), true)); }
    int known() const { return int(std::count_if(risks.begin(), risks.end(), [](auto f){ return f.has_value(); })); }
    int exit_count() const { return int(std::count_if(exits.begin(), exits.end(), [](auto& s){ return !s.empty(); })); }
    bool same() const { return exit_count() == 3 && exits[0] == exits[1] && exits[1] == exits[2]; }
    int reached_count() const { return int(services[0].reached()) + int(services[1].reached()); }
    bool connected() const { return reached_count() == 2; }
    bool expected_responses() const {
        // /v1/models is deliberately queried without an account credential.
        return services[0].success() && (services[1].success() || services[1].status == 401);
    }
    int dns_hits() const;
    bool dns_checked() const;
    std::string_view dns_status() const;
    std::string_view dns_explanation() const;
    std::string_view region_status() const;
    std::string source() const;
    Reading localized(Language lang) const;
};

struct Result {
    Reading reading;
    std::string issue;
    bool success = false;
};

// An empty value is never passed to a provider as a wildcard query.
std::string public_ip(std::string_view value);
std::string masked(std::string_view ip);
Result measure(const Request&, const Fetch&, std::stop_token);
bool valid_key(std::string_view key);
bool save_key(std::string_view key);
bool has_key();

} // namespace fc::ip
