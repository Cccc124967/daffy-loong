#pragma once

#include "service_route.h"
#include <algorithm>
#include <array>

namespace fc {

// Only these fixed destinations can be submitted to the managed HTTPS probe.
enum ServiceCategory { all_sites, tools, development, media, social };
inline std::string service_category(Language lang, int index) {
    static constexpr const char* keys[]{"home.all", "home.service.tools", "home.service.development",
                                        "home.service.media", "home.service.social"};
    return tr(lang, keys[index]);
}

struct Service {
    const char *name, *host;
    ServiceCategory category;
    unsigned accent;
};

// The first four services also appear on the compact card.
inline constexpr Service services[] = {
    {"Google",     "www.google.com",      tools, 0x4285F4},
    {"GitHub",     "github.com",          development, 0x24292F},
    {"YouTube",    "www.youtube.com",     media, 0xFF0033},
    {"Microsoft",  "www.microsoft.com",   tools, 0x00A4EF},
    {"Cloudflare", "www.cloudflare.com",  tools, 0xED791C},
    {"Wikipedia",  "www.wikipedia.org",   tools, 0x586882},
    {"Notion",     "www.notion.com",      tools, 0x36445D},
    {"GitLab",     "gitlab.com",          development, 0xE76336},
    {"Docker Hub", "hub.docker.com",      development, 0x2679DE},
    {"npm",        "www.npmjs.com",       development, 0xC83A42},
    {"Gitee",      "gitee.com",           development, 0xC72038},
    {"Netflix",    "www.netflix.com",     media, 0xE50914},
    {"Spotify",    "open.spotify.com",    media, 0x08A85A},
    {"Twitch",     "www.twitch.tv",       media, 0x8750DA},
    {"Bilibili",   "www.bilibili.com",    media, 0xEC6897},
    {"Discord",    "discord.com",         social, 0x5865F2},
    {"Reddit",     "www.reddit.com",      social, 0xED581B},
    {"Telegram",   "web.telegram.org",    social, 0x229ED9},
    {"Instagram",  "www.instagram.com",   social, 0xC13584},
    {"Weibo",      "weibo.com",           social, 0xE79B23},
};

inline std::vector<int> service_indices(int category) {
    std::vector<int> sites;
    for (int i = 0; i < int(std::size(services)); ++i)
        if (category == all_sites || services[i].category == category) sites.push_back(i);
    return sites;
}

// The compact card and all detail rows share one route. An engaged route
// without a listener represents an explicit "not ready" result. No route
// means no batch or results at all.
struct Checks {
    std::array<SpeedSample, std::size(services)> samples{};
    std::optional<ServiceRoute> route;
    bool failed = false, unavailable = false;
    bool operator==(const Checks&) const = default;
    bool busy() const {
        return std::ranges::any_of(samples, [](const auto& s) { return s.result.waiting(); });
    }
    bool stale(const ServiceRoute& current) const { return route && *route != current; }
    Checks clear() const {
        // JMN may retain another copy of the previous frame during a slide.
        for (const auto& sample : samples)
            if (sample.ticket) sample.ticket->cancellation().request_stop();
        return {};
    }
    Checks start(int site, int timeout_ms, const ServiceRoute& current, const SpeedSubmit& submit) const {
        Checks next = stale(current) ? clear() : *this;
        if (site < -1 || site >= int(samples.size())) return next;
        if (!next.busy()) next.failed = next.unavailable = false;
        next.route = current;
        for (int i = 0; i < int(samples.size()); ++i) {
            if ((site != -1 && site != i) || next.samples[i].result.waiting()) continue;
            // Even an unavailable core goes through the same completion path
            // for logging, without ever submitting an unproxied HTTPS job.
            if (!current.listener) {
                next.samples[i] = {{SpeedStatus::pending}, timeout_ms,
                    std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::offline})};
                continue;
            }
            next.samples[i] = measure({SpeedTarget::Kind::managed_https, services[i].host, 443,
                                       timeout_ms, current.listener}, submit);
        }
        return next;
    }
    Checks tick(const ServiceRoute& current) const {
        if (stale(current)) return clear();
        if (!busy()) return *this;
        Checks next = *this;
        for (auto& sample : next.samples) {
            if (!sample.result.waiting()) continue;
            sample.poll();
            if (sample.result.waiting()) continue;
            next.failed |= !sample.result.success();
            next.unavailable |= sample.result.status == SpeedStatus::offline;
        }
        return next;
    }
};

} // namespace fc
