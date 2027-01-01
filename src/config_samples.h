#pragma once

#include "mihomo_profile.h"
#include "i18n.h"

namespace fc {

inline constexpr int whitelist_profile = 3;

// Use rule mode so a later explicit Home selection can replace the fallback
// in the managed runtime without copying a user's nodes into the saved file.
inline constexpr char starter_yaml[] =
    "mixed-port: 17891\n"
    "allow-lan: false\n"
    "mode: rule\n"
    "log-level: info\n"
    "rules:\n"
    "  - MATCH,DIRECT\n";

// Names are part of the emitted YAML. Only give an unmodified built-in a
// localized display alias, never translate names entered by the user.
inline std::string sample_label(Language lang, const std::string& id, const std::string& name) {
    if (lang == Language::zh || id.empty() || id.starts_with("group-")) return name;
    const auto key = "config.sample." + id;
    return name == tr(Language::zh, key) ? tr(lang, key) : name;
}

inline constexpr auto default_probe_url = "https://www.gstatic.com/generate_204";

// Only the old bundled addresses identify legacy samples. A matching display
// name, region or node ID does not identify a disposable proxy.
inline bool legacy_sample_node(const mihomo::Node& node) {
    if (node.protocol != "socks5" || node.port != 1080) return false;
    for (auto id : {"hk", "jp", "sg", "kr", "us", "ca", "uk", "de"})
        if (node.server == std::string(id) + ".example.invalid") return true;
    return false;
}

// Templates share the current Home route. Only the managed runtime resolves
// its credentials, including for the health checks of url-test/fallback.
inline mihomo::Profile sample_profile(int index) {
    mihomo::Profile p;
    p.dns = {"system"};
    p.ipv6 = index == 1;
    if (index == 1) {
        p.groups = {
            {"auto", "自动选择", "url-test", {"default"}, default_probe_url, 300, 50, 5000},
            {"code", "开发工具", "select", {"auto"}},
            {"office", "协同办公", "fallback", {"default"}, default_probe_url, 300}
        };
        p.rules = {
            {"DOMAIN-SUFFIX", "github.com", "code"},
            {"DOMAIN-SUFFIX", "npmjs.org", "code"},
            {"DOMAIN-SUFFIX", "microsoft.com", "office"},
            {"DOMAIN-SUFFIX", "slack.com", "office"},
            {"DOMAIN-SUFFIX", "notion.so", "office"},
            {"IP-CIDR", "10.0.0.0/8", "@direct", true},
            {"GEOIP", "CN", "@direct", true},
            {"MATCH", "", "auto"}
        };
    } else if (index == 2) {
        p.groups = {
            {"auto", "自动选择", "url-test", {"default"}, default_probe_url, 120, 20, 3000},
            {"asia", "亚洲服", "select", {"auto"}},
            {"america", "美洲服", "select", {"auto"}},
            {"voice", "语音聊天", "select", {"auto"}},
            {"store", "游戏商店", "select", {"asia", "america", "@direct"}}
        };
        p.rules = {
            {"DOMAIN-SUFFIX", "steampowered.com", "store"},
            {"DOMAIN-SUFFIX", "epicgames.com", "store"},
            {"DOMAIN-SUFFIX", "discord.com", "voice"},
            {"DOMAIN-SUFFIX", "nintendo.net", "asia"},
            {"DOMAIN", "us.battle.net", "america"},
            {"DOMAIN-SUFFIX", "steamcontent.com", "@direct"},
            {"MATCH", "", "auto"}
        };
    } else if (index == whitelist_profile) {
        p.rules = {
            {"DOMAIN", "github.com", "default"},
            {"DOMAIN-SUFFIX", "bilibili.com", "@direct"},
            {"DOMAIN-SUFFIX", "taobao.com", "@direct"},
            {"DOMAIN-SUFFIX", "lan", "@direct"},
            {"DOMAIN-SUFFIX", "local", "@direct"},
            {"DOMAIN", "localhost", "@direct"},
            {"IP-CIDR", "127.0.0.0/8", "@direct", true},
            {"IP-CIDR", "192.168.0.0/16", "@direct", true},
            {"IP-CIDR", "10.0.0.0/8", "@direct", true},
            {"IP-CIDR", "172.16.0.0/12", "@direct", true},
            {"IP-CIDR", "169.254.0.0/16", "@direct", true},
            {"IP-CIDR6", "::1/128", "@direct", true},
            {"IP-CIDR6", "fc00::/7", "@direct", true},
            {"IP-CIDR6", "fe80::/10", "@direct", true},
            {"MATCH", "", "default"}
        };
    } else {
        p.groups = {
            {"auto", "自动选择", "url-test", {"default"}, default_probe_url, 300, 50, 5000},
            {"google", "谷歌服务", "select", {"auto"}},
            {"media", "流媒体", "select", {"auto"}},
            {"chat", "即时通讯", "select", {"auto"}}
        };
        p.rules = {
            {"DOMAIN-SUFFIX", "google.com", "google"},
            {"DOMAIN-SUFFIX", "apple.com", "@direct"},
            {"DOMAIN", "github.com", "auto"},
            {"DOMAIN-SUFFIX", "youtube.com", "media"},
            {"DOMAIN-KEYWORD", "telegram", "chat"},
            {"DOMAIN-SUFFIX", "doubleclick.net", "@reject"},
            {"DOMAIN-SUFFIX", "netflix.com", "media"},
            {"DOMAIN", "accounts.google.cn", "google"},
            {"DOMAIN-SUFFIX", "t.me", "chat"},
            {"IP-CIDR", "192.168.0.0/16", "@direct", true},
            {"GEOIP", "CN", "@direct", true},
            {"MATCH", "", "auto"}
        };
    }
    p.groups.push_back({"default", "默认代理", "select", {}, {}, 0, 0, 0, true});
    return p;
}

} // namespace fc
