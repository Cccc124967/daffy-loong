#include "../src/config_routes.h"
#include <iostream>

// Keep these checks active in Release builds.
#define CHECK(...) do { if (!(__VA_ARGS__)) { \
    std::cerr << "Config demo failed at line " << __LINE__ << ": " #__VA_ARGS__ "\n"; return 1; \
} } while (false)

int main() {
    using namespace fc;
    ConfigDemo demo;
    for (const auto& p : demo.profiles) {
        const auto text = mihomo::yaml(p);
        CHECK(p.nodes.empty() && p.dns == std::vector<std::string>{"system"});
        CHECK(!text.empty() && text.find(".invalid") == text.npos && text.find("example.cn") == text.npos);
        CHECK(text.find("x-daffy-home: pending") != text.npos && text.find("\"REJECT\"") != text.npos);
        CHECK(std::ranges::count(p.groups, true, &mihomo::Group::follow_home) == 1);
        for (const auto& group : p.groups)
            CHECK(group.type == "select" || group.url == default_probe_url);
    }
    // Extra explicit nodes exercise the independent, user-editable YAML catalog.
    for (auto& p : demo.profiles)
        p.nodes = {{"hk", "香港 01", "socks5", "hk.test", 1080}, {"jp", "东京 01", "socks5", "jp.test", 1080}};
    demo.select(0);
    const auto original = demo;
    const auto& daily = original.profile();
    CHECK(demo.selected == 0 && demo.names.size() == 4 && demo.profiles.size() == demo.names.size());
    CHECK(mihomo::validate(daily).empty() && demo.yaml == mihomo::yaml(daily));
    CHECK(demo.yaml.starts_with("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\n"
                                "ipv6: false\nunified-delay: true\ntcp-concurrent: true\n"
                                "dns:\n  enable: true\n  enhanced-mode: redir-host\n  nameserver:\n    - \"system\"\n"));
    CHECK(demo.yaml.find("bind-address:") == std::string::npos && demo.yaml.find("lan-allowed-ips:") == std::string::npos);
    CHECK(demo.yaml.find("fake-ip-") == std::string::npos);
    CHECK(demo.yaml.find("proxies:\n  - name: \"香港 01\"\n    type: socks5\n") != std::string::npos);
    CHECK(demo.yaml.find("proxy-groups:\n  - name: \"自动选择\"\n    type: url-test\n") != std::string::npos);
    CHECK(demo.yaml.find("rules:\n  - \"DOMAIN-SUFFIX,google.com,谷歌服务\"\n") != std::string::npos);
    CHECK(demo.yaml.ends_with("  - \"GEOIP,CN,DIRECT,no-resolve\"\n  - \"MATCH,自动选择\"\n"));

    CHECK(parse_mixed_port("1") == 1 && parse_mixed_port("65535") == 65535);
    for (const auto* bad : {"", "0", "-1", " 80", "80 ", "123abc", "65536", "999999999999"})
        CHECK(parse_mixed_port(bad) == 0);
    CHECK(yaml_excerpt(demo.yaml, 0).empty() && yaml_excerpt("", 1).empty());
    const auto excerpt = yaml_excerpt(demo.yaml, 14);
    CHECK(excerpt.size() == 14 && excerpt.front() == YamlLine{1, "mixed-port: ", "7890"});
    CHECK(excerpt[0].literal() && excerpt[1].literal() && !excerpt[2].literal());
    CHECK(excerpt[7] == YamlLine{8, "dns:", ""} && excerpt[8] == YamlLine{9, "  enable: ", "true"});
    CHECK(excerpt[9] == YamlLine{10, "  enhanced-mode: ", "redir-host"});
    CHECK(excerpt[11] == YamlLine{12, "    - ", "\"system\""});
    std::string reconstructed;
    for (const auto& line : yaml_excerpt(demo.yaml, 1000)) reconstructed += line.prefix + line.value + "\n";
    CHECK(reconstructed == demo.yaml);

    const auto all = filter_rules(daily, "");
    CHECK(all.size() == daily.rules.size() && all.size() > 3 && all.back().fixed());
    const auto github = filter_rules(daily, "GitHub.COM");
    CHECK(github.size() == 1 && github.front().index == 2 && github.front().number() == "03");
    CHECK(github.front().name == "自动选择" && !github.front().fixed());
    CHECK(filter_rules(daily, "domain-keyword").size() == 1);
    CHECK(filter_rules(daily, "拒绝").size() == 1);
    CHECK(filter_rules(daily, "missing.invalid").empty());

    // Changing language only updates labels. The preview and YAML keep their
    // original names and IDs, even when a custom name matches a translation.
    {
        apply_language(Language::en);
        CHECK(demo.display_name(Language::en, 0) == "Everyday");
        CHECK(demo.display_names(Language::zh) == demo.names);
        CHECK(filter_rules(daily, "reject").size() == 1);
        CHECK(filter_rules(daily, "Auto select").size() == 2);
        CHECK(target_label(Language::en, daily, "jp") == "Tokyo 01");
        CHECK(target_label(Language::zh, daily, "@reject") == "拒绝");
        CHECK(mihomo::yaml(daily) == original.yaml && demo == original);
        auto profiles = demo;
        CHECK(profiles.create("Work").empty());
        CHECK(profiles.display_name(Language::en, 1) != "Work");
        CHECK(profiles.display_name(Language::en, profiles.selected) == "Work");
        CHECK(profiles.display_name(Language::zh, profiles.selected) == "Work");
        auto customized = daily;
        CHECK(mihomo::remove_group(customized, "auto") == tf("config.error.used_by_group", "Google"));
        CHECK(mihomo::save_group(customized, {"", "Tokyo 01", "select", {"jp"}}).empty());
        customized.groups.front().name = "我的线路";
        CHECK(target_label(Language::en, customized, "auto") == "我的线路");
        for (const auto lang : {Language::en, Language::zh}) {
            const auto policies = rule_choices(lang, customized);
            CHECK(policies.id_for(policies.label_for("@reject")) == "@reject");
            CHECK(policies.id_for(policies.label_for("@direct")) == "@direct");
            CHECK(policies.id_for(policies.label_for("jp")) == "jp");
            CHECK(policies.id_for("Tokyo 01") == customized.groups.back().id);
            const auto strategies = group_strategies(lang);
            for (const auto* id : {"select", "url-test", "fallback"})
                CHECK(strategies.id_for(strategies.label_for(id)) == id);
            const auto levels = config_log_levels(lang);
            for (const auto* id : {"debug", "info", "warning", "error", "silent"})
                CHECK(levels.id_for(levels.label_for(id)) == id);
        }
        customized.mixed_port = 0;
        CHECK(mihomo::validate(customized) == "Enter a mixed port from 1 to 65535.");
        apply_language(Language::zh);
        CHECK(mihomo::validate(customized) == tr(Language::zh, "config.error.mixed_port"));
    }

    const int last = all.back().index;
    CHECK(move_rule(daily, last, 0) == daily && move_rule(daily, 0, last) == daily);
    CHECK(move_rule(daily, -1, 0) == daily && move_rule(daily, 0, last + 1) == daily);
    auto changed = move_rule(daily, 0, 2);
    CHECK(changed.rules[2] == daily.rules.front() && changed.rules.back() == daily.rules.back());
    CHECK(move_rule(changed, 2, 0) == daily);

    changed.mode = "global";
    changed.mixed_port = 10808;
    changed.allow_lan = changed.ipv6 = true;
    changed.log_level = "warning";
    changed.tcp_concurrent = changed.unified_delay = changed.dns_enabled = false;
    demo.update(changed);
    CHECK(demo.yaml.starts_with("mixed-port: 10808\nallow-lan: true\nbind-address: \"*\"\nlan-allowed-ips:\n"
                                "  - \"192.168.0.0/16\"\n  - \"10.0.0.0/8\"\n  - \"172.16.0.0/12\"\n  - \"fc00::/7\"\n"
                                "mode: global\nlog-level: warning\n"
                                "ipv6: true\nunified-delay: false\ntcp-concurrent: false\n"
                                "dns:\n  enable: false\nproxies:\n"));
    CHECK(demo.yaml.find("rules:\n  - \"DOMAIN-SUFFIX,apple.com,DIRECT\"\n") != std::string::npos);
    const auto modified_yaml = demo.yaml;
    for (int i : {1, 2, 3}) {
        demo.select(i);
        CHECK(demo.profile() == original.profiles[i] && demo.profile().nodes == daily.nodes);
        CHECK(mihomo::validate(demo.profile()).empty() && demo.yaml == mihomo::yaml(demo.profile()));
        CHECK(!demo.yaml.empty() && demo.yaml != original.yaml && demo.yaml != modified_yaml);
    }
    CHECK(demo.names[3] == "白名单分流" && demo.profile().rules.size() == 15);
    CHECK(demo.yaml.find("DOMAIN,github.com,默认代理") != std::string::npos);
    CHECK(demo.yaml.find("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve") != std::string::npos);
    CHECK(demo.yaml.find("GEOIP,CN") == std::string::npos && demo.yaml.ends_with("  - \"MATCH,默认代理\"\n"));
    CHECK(config_entries(" \t+.lan \r\n \n localhost\n\n") == std::vector<std::string>{"+.lan", "localhost"});
    CHECK(config_entries(config_lines(daily.lan_allowed_ips)) == daily.lan_allowed_ips);
    CHECK(config_entries(config_lines(daily.fake_ip_filter)) == daily.fake_ip_filter);
    demo.select(0);
    CHECK(demo.profile() == changed && demo.yaml == modified_yaml);
    demo.update(daily);
    CHECK(demo == original);

    auto modified = daily;
    modified.rules.front() = {"DOMAIN-KEYWORD", R"(a"b\c #test)", "@reject"};
    CHECK(mihomo::yaml(modified).find(R"("DOMAIN-KEYWORD,a\"b\\c #test,REJECT")") != std::string::npos);
    modified.rules.front() = {"IP-CIDR6", "2001:db8::/32", "jp", true};
    CHECK(mihomo::yaml(modified).find("\"IP-CIDR6,2001:db8::/32,东京 01,no-resolve\"") != std::string::npos);
    const auto invalid = [](const mihomo::Profile& p) {
        return !mihomo::validate(p).empty() && mihomo::yaml(p).empty();
    };
    for (const auto& bad : std::vector<mihomo::Rule>{
             {"MATCH", "", "@direct"}, {"DOMAIN", "a..b", "@direct"}, {"DOMAIN", "example.org", "missing"},
             {"DOMAIN", "example.org", "jp", true}, {"DOMAIN-KEYWORD", "x,\nfoo", "@direct"},
             {"DOMAIN-KEYWORD", "", "@direct"}, {"IP-CIDR", "10.0.0.0/33", "@direct"},
             {"IP-CIDR6", "10.0.0.0/16", "@direct"}, {"DST-PORT", "65536", "@direct"}}) {
        modified.rules.front() = bad;
        CHECK(invalid(modified));
    }
    const auto rejects = [&](auto change) {
        auto candidate = daily;
        change(candidate);
        return invalid(candidate);
    };
    CHECK(rejects([](auto& p) { p.rules.pop_back(); }));
    CHECK(rejects([](auto& p) { p.mixed_port = 0; }));
    CHECK(rejects([](auto& p) { p.mixed_port = 65536; }));
    CHECK(rejects([](auto& p) { p.mode = "unknown"; }));
    CHECK(rejects([](auto& p) { p.log_level = "info\nmode: global"; }));
    CHECK(rejects([](auto& p) { p.dns.clear(); }));
    CHECK(rejects([](auto& p) { p.dns = {"https://"}; }));

    auto lan = daily;
    lan.allow_lan = true;
    lan.bind_address = "[fd00::1]";
    lan.lan_allowed_ips = {"fd00::/64", "192.168.1.5/32"};
    lan.lan_disallowed_ips = {"fd00::5/128"};
    const auto shared = mihomo::yaml(lan);
    CHECK(shared.find("bind-address: \"[fd00::1]\"\nlan-allowed-ips:\n  - \"fd00::/64\"\n"
                      "  - \"192.168.1.5/32\"\nlan-disallowed-ips:\n  - \"fd00::5/128\"\n") != std::string::npos);
    lan.allow_lan = false;
    CHECK(mihomo::yaml(lan) == original.yaml);
    lan.allow_lan = true;
    CHECK(mihomo::yaml(lan) == shared);
    lan.bind_address = "192.168.1.2";
    CHECK(mihomo::validate(lan).empty());
    for (const auto* bad : {"", "lan.invalid", "192.168.1.2:7890", "192.168.1.555", "fd00::1", "[::1]:7890"})
        CHECK(rejects([&](auto& p) { p.bind_address = bad; }));
    for (const auto* bad : {"192.168.0.2", "192.168.0.0/33", "10.1.2.0/-1", "0.0.0.0/0", "::/0", "fd00::/129"})
        CHECK(rejects([&](auto& p) { p.lan_allowed_ips = {bad}; }));
    CHECK(rejects([](auto& p) { p.lan_allowed_ips.clear(); }));
    CHECK(rejects([](auto& p) { p.lan_allowed_ips.push_back("192.168.6.1/16"); }));
    CHECK(rejects([](auto& p) { p.lan_disallowed_ips = {"fc00:0:0:0::/7"}; }));
    CHECK(rejects([](auto& p) { p.lan_disallowed_ips = {"10.0.0.1/33"}; }));

    auto fake = daily;
    fake.fake_ip = true;
    fake.fake_ip_filter.push_back("*.example.invalid");
    const auto mapped = mihomo::yaml(fake);
    CHECK(mapped.find("  enhanced-mode: fake-ip\n  fake-ip-range: \"198.18.0.1/16\"\n  fake-ip-filter:\n"
                      "    - \"+.lan\"\n    - \"+.local\"\n    - \"localhost\"\n    - \"*.example.invalid\"\n") != std::string::npos);
    fake.dns_enabled = false;
    CHECK(mihomo::yaml(fake).find("dns:\n  enable: false\nproxies:") != std::string::npos);
    fake.dns_enabled = true;
    CHECK(mihomo::yaml(fake) == mapped);
    fake.fake_ip = false;
    CHECK(mihomo::yaml(fake) == original.yaml);
    fake.fake_ip = true;
    fake.fake_ip_range = "198.19.0.0/20";
    fake.fake_ip_filter.clear();
    CHECK(mihomo::yaml(fake).find("  fake-ip-range: \"198.19.0.0/20\"\n  fake-ip-filter: []\n") != std::string::npos);
    for (const auto* bad : {"", "198.18.0.1", "fd00::1/64", "198.18.0.1/32", "198.18.0.1/0"})
        CHECK(rejects([&](auto& p) { p.fake_ip_range = bad; }));
    for (const auto* bad : {"", "*.", "*.a..b", "192.168.1.1", "http://dns.invalid", "a\nb", "rule-set:demo", "*.a.*"})
        CHECK(rejects([&](auto& p) { p.fake_ip_filter = {bad}; }));
    CHECK(rejects([](auto& p) { p.fake_ip_filter.push_back("LOCALHOST."); }));

    // Rules and nested groups reference stable IDs, even after a rename.
    auto edited = daily;
    auto renamed = edited.groups.front();
    renamed.name = "优选线路";
    CHECK(mihomo::save_group(edited, renamed).empty());
    CHECK(edited.groups.front().id == "auto" && edited.rules == daily.rules);
    const auto named = mihomo::yaml(edited);
    CHECK(named.find("自动选择") == std::string::npos);
    CHECK(named.find("      - \"优选线路\"\n") != std::string::npos);
    CHECK(named.ends_with("  - \"MATCH,优选线路\"\n"));
    const auto saved = edited;
    CHECK(!mihomo::remove_group(edited, "auto").empty() && edited == saved);
    CHECK(!mihomo::remove_group(edited, "google").empty() && edited == saved);
    CHECK(!mihomo::remove_group(edited, "unknown").empty() && edited == saved);

    mihomo::Group extra{"", "备用出口", "select", {"auto", "jp"}};
    CHECK(mihomo::save_group(edited, extra).empty());
    extra = edited.groups.back();
    CHECK(!extra.id.empty() && edited.groups.size() == saved.groups.size() + 1);
    CHECK(mihomo::save_group(edited, {"", "上级", "select", {extra.id}}).empty());
    const auto parent_id = edited.groups.back().id;
    CHECK(parent_id != extra.id && !mihomo::remove_group(edited, extra.id).empty());
    const auto nested = edited;
    renamed.members.push_back(parent_id);
    CHECK(!mihomo::save_group(edited, renamed).empty() && edited == nested);
    CHECK(mihomo::remove_group(edited, parent_id).empty());
    extra.type = "fallback";
    extra.url = "http://[2001:db8::1]:8080/check";
    extra.interval = 90;
    CHECK(mihomo::save_group(edited, extra).empty() && edited.groups.back() == extra);
    extra.type = "select";
    CHECK(mihomo::save_group(edited, extra).empty());
    CHECK(edited.groups.back().url.empty() && edited.groups.back().interval == 0);
    CHECK(mihomo::remove_group(edited, extra.id).empty() && edited == saved);

    for (const auto* bad : {"", " 备用", "名,称", "a\nb", "a\tb", "直连", "拒绝", "DIRECT",
                            "reject", "GLOBAL", "香港 01", "优选线路"}) {
        CHECK(!mihomo::save_group(edited, {"", bad, "select", {"jp"}}).empty() && edited == saved);
    }
    for (const auto& bad : std::vector<mihomo::Group>{
             {"missing", "备用", "select", {"jp"}}, {"auto", "备用", "select", {"auto"}},
             {"", "备用", "select", {}}, {"", "备用", "select", {"jp", "jp"}},
             {"", "备用", "select", {"missing"}}, {"", "备用", "invalid", {"jp"}},
             {"", "备用", "url-test", {"jp"}, "https://", 60},
             {"", "备用", "fallback", {"jp"}, "https://check.invalid", 0},
             {"", "备用", "fallback", {"jp"}, "http://bad port:8000", 30},
             {"", "备用", "url-test", {"jp"}, "https://check.invalid:65536", 30}}) {
        CHECK(!mihomo::save_group(edited, bad).empty() && edited == saved);
    }

    for (const auto* bad : {"", " 方案", "方案 ", "日常配置"})
        CHECK(!demo.create(bad).empty() && demo == original);
    CHECK(demo.create("备用配置").empty() && demo.selected == int(original.profiles.size()));
    CHECK(demo.profile().nodes == daily.nodes && demo.profile().groups.empty() && demo.profile().dns.empty());
    CHECK(demo.names.size() == demo.profiles.size() && demo.names.back() == "备用配置");
    CHECK(!demo.profile().dns_enabled && demo.profile().rules == std::vector<mihomo::Rule>{{"MATCH", "", "@direct"}});
    CHECK(demo.yaml.ends_with("proxy-groups: []\nrules:\n  - \"MATCH,DIRECT\"\n"));

    // Use a synthetic Home catalog. No preview.ini or user connection details are read.
    std::vector<Endpoint> catalog{
        {"jp-tokyo-01", "日本 · 东京 01", "JP", "VLESS", 32},
        {"hk-01", "中国 · 香港 01", "HK", "Trojan", 19},
        {"osaka", "日本 · 大阪 01", "JP", "SOCKS5", 27},
        {"local", "DIRECT", "US", "HTTP", 60}};
    catalog[2].options.server = "private.test";
    Home home;
    const DesktopPreview empty(home, {});
    CHECK(empty.config.profile().home_target.empty() && empty.config.profile().routes.empty());
    auto obsolete = catalog;
    obsolete[0].retired = true;
    home.selected = 0;
    const DesktopPreview stale(home, obsolete);
    CHECK(stale.config.profile().home_target.empty() && stale.config.profile().routes.empty());
    home.custom = {{"a", "港日线路", "", {1, 0}}, {"b", "备用", "", {2}}, {"c", "东京 01", "", {3}}};
    DesktopPreview session(home, catalog);
    auto& plans = session.config;
    CHECK(plans.selected == whitelist_profile && plans.profile().home_target == "endpoint:jp-tokyo-01");
    CHECK(plans.profile().groups.front().follow_home);
    const auto original_rules = plans.profile().rules;
    const auto original_members = plans.profile().groups.front().members;
    CHECK(mihomo::effective_members(plans.profile(), plans.profile().groups.front()) ==
          std::vector<std::string>{"endpoint:jp-tokyo-01"});
    CHECK(plans.yaml.find("default-selected: \"日本 · 东京 01\"") != std::string::npos);
    CHECK(plans.yaml.find("x-daffy-hop: \"jp-tokyo-01\"") != std::string::npos);
    CHECK(plans.yaml.find("\n    server:") == std::string::npos);
    CHECK(plans.yaml.find("港日线路") == std::string::npos);
    CHECK(mihomo::target_name(plans.profile(), "route:c") == "东京 01");
    CHECK(route_path(plans.profile(), "route:a") == "中国 · 香港 01 → 日本 · 东京 01");
    CHECK(route_path(plans.profile(), "route:a", true) == "香港 → 东京");
    CHECK(route_owner(plans, "a").empty());
    auto linked = plans.profile();
    CHECK(mihomo::save_group(linked, {"", "固定线路", "select", {"route:a"}}).empty());
    CHECK(mihomo::save_group(linked, {"", "测速线路", "url-test", {"route:b", "default"}, default_probe_url, 60}).empty());
    plans.update(linked);
    CHECK(route_owner(plans, "a") == "白名单分流 / 固定线路");
    home.active_group = "a";
    home.relays = {1};
    session.update_home(home, catalog);
    CHECK(plans.profile().home_target == "route:a" && plans.profile().rules == original_rules);
    CHECK(plans.profile().groups.front().members == original_members);
    CHECK(plans.yaml.find("default-selected: \"港日线路\"") != std::string::npos);
    CHECK(plans.yaml.find("dialer-proxy: \"港日线路 · 中转 1\"") != std::string::npos);
    CHECK(plans.yaml.find("private.test") == std::string::npos && plans.yaml.find("DOMAIN,github.com,默认代理") != std::string::npos);
    CHECK(plans.yaml.find("name: \"港日线路\"") == plans.yaml.rfind("name: \"港日线路\""));
    CHECK(plans.yaml.find("name: \"港日线路\"") != std::string::npos);
    // Edit the path, rename the route to collide with a group and switch to
    // another plan. The reference stays bound by ID even with the plan hidden.
    plans.select(0);
    home.custom[0].path = {2, 1, 0};
    home.relays = {2, 1};
    home.custom[0].name = "固定线路";
    session.update_home(home, catalog);
    CHECK(plans.yaml.find("default-selected: \"固定线路\"") != std::string::npos);
    CHECK(route_owner(plans, "a") == "白名单分流 / 固定线路");
    plans.select(whitelist_profile);
    CHECK(plans.profile().groups[1].members == std::vector<std::string>{"route:a"});
    CHECK(plans.yaml.find("default-selected: \"固定线路 · 线路\"") != std::string::npos);
    CHECK(plans.yaml.find("dialer-proxy: \"固定线路 · 线路 · 中转 2\"") != std::string::npos);
    home.active_group.clear();
    home.relays.clear();
    home.selected = 2;
    session.update_home(home, catalog);
    CHECK(plans.profile().home_target == "endpoint:osaka");
    CHECK(plans.yaml.find("default-selected: \"日本 · 大阪 01\"") != std::string::npos);
    CHECK(plans.yaml.find("private.test") == std::string::npos);
    CHECK(plans.profile().groups[1] == linked.groups[1] && plans.profile().groups[2] == linked.groups[2]);
    auto only_home = plans.profile();
    auto follow = only_home.groups.front();
    follow.members.clear();
    follow.name = "首页出口";
    CHECK(mihomo::save_group(only_home, follow).empty());
    CHECK(mihomo::yaml(only_home).ends_with("  - \"MATCH,首页出口\"\n"));
    follow.follow_home = false;
    CHECK(!mihomo::save_group(only_home, follow).empty());
    follow = only_home.groups.front();
    follow.type = "fallback";
    follow.url = "https://example.invalid/";
    follow.interval = 60;
    follow.members = {"route:a"};
    CHECK(mihomo::save_group(only_home, follow).empty() && !only_home.groups.front().follow_home);
    CHECK(mihomo::yaml(only_home).find("default-selected:") == std::string::npos);
    auto broken = only_home;
    broken.home_target = "missing";
    CHECK(invalid(broken));
    broken = only_home;
    broken.routes[0].hops.clear();
    CHECK(invalid(broken));
    broken = only_home;
    broken.groups[0].members = {"route:missing"};
    CHECK(invalid(broken));
    broken = only_home;
    broken.rules[0].target = "route:b";
    CHECK(invalid(broken));
    CHECK(plans.create("另一方案").empty() && plans.profile().routes == only_home.routes);
    CHECK(plans.profile().home_target == "endpoint:osaka");
    home.custom.erase(home.custom.begin());
    home.custom[0].name = " 固定,线路 ";
    home.selected = 3;
    session.update_home(home, catalog);
    plans.select(whitelist_profile);
    CHECK(!plans.yaml.empty() && route_owner(plans, "a").empty());
    CHECK(plans.profile().groups[1].members == std::vector<std::string>{"@reject"});
    CHECK(plans.yaml.find("固定，线路") != std::string::npos);
    CHECK(plans.yaml.find("default-selected: \"DIRECT · 线路\"") != std::string::npos);
    CHECK(plans.profile().rules == original_rules);
    std::cout << "PASS config demo\n";
}
