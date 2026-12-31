#pragma once
#include "proxy_measure.h"
#include "route_nodes.h"
#include "../core/src/readback.h"
#include <span>

namespace fc::measurement {

struct Request {
    std::vector<std::string> path;
    std::weak_ptr<SpeedMailbox> ticket;

    void finish(SpeedResult result) const {
        if (auto box = ticket.lock(); box && box->load().waiting()) box->store(result);
    }
};

// Alias every hop per route. A node reused directly and as an exit via a
// relay must not resolve to the same adapter inside the measuring core.
struct Plan {
    std::vector<RouteHop> hops;
    std::vector<std::string> exits;
    explicit Plan(std::span<const Request> requests) {
        for (const auto& request : requests) {
            std::string upstream;
            for (const auto& id : request.path) {
                const auto alias = "probe" + std::to_string(hops.size());
                hops.push_back({id, alias, upstream});
                upstream = alias;
            }
            exits.push_back(upstream);
        }
    }
    std::string url(size_t row, int timeout_ms) const {
        return "/proxies/" + exits.at(row) +
            "/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=" +
            std::to_string(timeout_ms) + "&expected=204";
    }
    std::string payload(const RouteResolver& resolve, std::uint16_t port, const std::string& token) const {
        if (!port || token.size() != 64 || token.find_first_not_of("0123456789abcdef") != token.npos ||
            hops.empty() || std::ranges::find(exits, "") != exits.end()) return {};
        const auto rows = resolve(hops);
        if (!rows || rows->size() != hops.size()) return {};
        std::string yaml =
            "allow-lan: false\nmode: rule\nlog-level: silent\ngeo-auto-update: false\n"
            "profile: {store-selected: false, store-fake-ip: false}\n"
            "external-controller: 127.0.0.1:" + std::to_string(port) +
            "\nsecret: '" + token + "'\nrules: ['MATCH,REJECT']\nproxies:\n";
        for (const auto& entry : *rows) {
            if (!entry.starts_with('{') || !entry.ends_with('}') ||
                entry.find_first_of("\r\n") != entry.npos) return {};
            yaml += "  - " + entry + "\n";
            if (yaml.size() > 8 * 1024 * 1024) return {};
        }
        return yaml;
    }
};

inline SpeedResult outcome(const core::Result<std::string>& reply, int timeout_ms, bool elapsed) {
    if (!reply.ok()) {
        if (elapsed || reply.status.error == core::Error::timeout ||
            (reply.status.error == core::Error::controller_http && reply.status.native_code == 504))
            return {SpeedStatus::timeout};
        return {SpeedStatus::failed};
    }
    std::optional<std::uint32_t> delay;
    if (!core::readback::delay(reply.value, delay).ok()) return {SpeedStatus::failed};
    if (*delay > unsigned(timeout_ms)) return {SpeedStatus::timeout};
    return {SpeedStatus::ok, int(*delay)};
}

} // namespace fc::measurement
