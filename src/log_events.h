#pragma once

#include "config_routes.h"
#include "logbook.h"
#include "preferences.h"
#include "service_model.h"
#include <algorithm>
#include <format>

namespace fc {
namespace log_detail {

// Only display names may enter the log. Never format a profile, connection
// options, subscription address or even a pasted link in a name field.
inline std::string label(Language lang, const std::string& name) {
    if (name.find("://") != name.npos || name.find_first_of("\r\n\t?@=") != name.npos)
        return tr(lang, "event.hidden");
    return name;
}

inline std::string mode(Language lang, ProxyMode value) {
    return tr(lang, value == ProxyMode::rule ? "event.rule" : value == ProxyMode::global ? "event.global" : "event.direct");
}

inline std::string state(Language lang, bool enabled) { return tr(lang, enabled ? "event.on" : "event.off"); }

inline std::string argument(Language lang, bool value) { return state(lang, value); }
template<class T> const T& argument(Language, const T& value) { return value; }

inline auto visible_node_count() {
    return std::ranges::count(endpoints(), false, &Endpoint::retired);
}

inline std::string route(Language lang, const Home& home) {
    if (!home.yaml_target.empty()) return tr(lang, "home.route.fromYaml") + " · " + label(lang, home.yaml_target);
    const auto line = current_group(home);
    const auto name = label(lang, group_label(lang, line));
    if (home.active_group.empty()) return name;
    std::string path;
    for (int i : line.path) {
        if (!path.empty()) path += " → ";
        path += label(lang, endpoint_label(lang, endpoints().at(i)));
    }
    return tf(lang, "event.path", name, path);
}

inline void file_status(Logbook& log, const char* source, const char* file, bool before, bool after) {
    if (before == after) return;
    log.event(after ? LogLevel::info : LogLevel::error, source, [&](Language lang) {
        return tf(lang, after ? "event.read" : "event.write_fail", file);
    });
}
} // namespace log_detail

inline void log_stats(Logbook& log, bool saved, bool reset) {
    if (!saved) log.note(LogLevel::error, "应用", reset ? "event.reset_fail" : "event.stats_fail");
    else log.note(LogLevel::info, "应用", reset ? "event.reset" : "event.stats_ok");
}

inline void log_start(Logbook& log, const DesktopPreview& session, const Preferences& prefs) {
    const auto& home = session.home;
    const auto& plan = session.config;
    log.note(LogLevel::info, "应用", "event.started");
    if (using_renderer != Renderer::unknown) {
        const bool fallback = prefs.renderer != using_renderer;
        log.event(fallback ? LogLevel::warning : LogLevel::debug, "应用", [&](Language lang) {
            const auto active = renderer_name(lang, using_renderer);
            return fallback ? tf(lang, "event.fallback", renderer_name(lang, prefs.renderer), active) :
                              tf(lang, "event.renderer", active);
        });
    }
    log.event(LogLevel::debug, "订阅", [&](Language lang) {
        return tf(lang, "event.nodes", log_detail::visible_node_count(), home.custom.size());
    });
    log.event(LogLevel::info, "配置", [&](Language lang) {
        return tf(lang, "event.plan", log_detail::label(lang, plan.display_name(lang, plan.selected)),
                  plan.profile().groups.size(), plan.profile().rules.size());
    });
    log.event(LogLevel::info, "代理", [&](Language lang) { return tf(lang, "event.current", log_detail::route(lang, home)); });
    log.event(LogLevel::info, "代理", [&](Language lang) {
        return tf(lang, "event.mode", log_detail::mode(lang, home.mode),
                  log_detail::state(lang, home.system_proxy), log_detail::state(lang, home.tun));
    });
    log_detail::file_status(log, "代理", "preview.ini", true, home.saved);
    log_detail::file_status(log, "设置", "ui.ini", true, prefs.saved);
}

inline void log_home(Logbook& log, const Home& before, const Home& after) {
    using log_detail::label;
    const auto proxy = [&](auto render) { log.event(LogLevel::info, "代理", render); };
    log_detail::file_status(log, "代理", "preview.ini", before.saved, after.saved);
    if (before.system_proxy != after.system_proxy)
        proxy([&](Language l) { return tf(l, "event.system", log_detail::state(l, after.system_proxy)); });
    if (before.tun != after.tun)
        proxy([&](Language l) { return tf(l, "event.tun", log_detail::state(l, after.tun)); });
    if (before.mode != after.mode)
        proxy([&](Language l) { return tf(l, "event.mode_changed", log_detail::mode(l, after.mode)); });
    if (before.custom != after.custom) {
        for (const auto& line : before.custom)
            if (std::ranges::find(after.custom, line.id, &Group::id) == after.custom.end())
                proxy([&](Language l) { return tf(l, "event.remove", label(l, line.name)); });
        for (const auto& line : after.custom) {
            const auto old = std::ranges::find(before.custom, line.id, &Group::id);
            if (old == before.custom.end())
                proxy([&](Language l) { return tf(l, "event.add", label(l, line.name), line.path.size()); });
            else if (old->name != line.name)
                proxy([&](Language l) { return tf(l, "event.rename", label(l, old->name), label(l, line.name)); });
            else if (*old != line)
                proxy([&](Language l) { return tf(l, "event.edit", label(l, line.name)); });
        }
    }
    if (selected_route_changed(before, after))
        proxy([&](Language l) { return tf(l, "event.selected", log_detail::route(l, after)); });
    if (before.catalog_revision != after.catalog_revision)
        log.event(LogLevel::info, "订阅", [&](Language l) { return tf(l, "event.catalog", log_detail::visible_node_count()); });
    if (before.subscription != after.subscription)
        log.note(LogLevel::debug, "订阅", "event.subscription");
    if (before.updated != after.updated)
        log.note(LogLevel::info, "订阅", "event.update");
}

inline void log_config(Logbook& log, const ConfigDemo& before, const ConfigDemo& after) {
    const auto put = [&](std::string_view key, auto... args) {
        log.event(LogLevel::info, "配置", [&](Language lang) {
            const auto name = log_detail::label(lang, after.display_name(lang, after.selected));
            return tf(lang, "event.profile", name, tf(lang, key, log_detail::argument(lang, args)...));
        });
    };
    if (before.names.size() < after.names.size()) return put("event.created");
    if (before.names.size() > after.names.size()) {
        log.event(LogLevel::info, "配置", [&](Language lang) {
            return tf(lang, "event.profile", log_detail::label(lang, before.display_name(lang, before.selected)),
                      tr(lang, "config.profile.deleted"));
        });
        return;
    }
    if (before.selected != after.selected) return put("event.activated");
    if (before.names != after.names) return put("config.profile.renamed");
    const auto& a = before.profile();
    const auto& b = after.profile();
    if (a.mode != b.mode) put("event.routing");
    if (a.mixed_port != b.mixed_port) put("event.port");
    if (a.log_level != b.log_level) put("event.log_level", b.log_level);
    if (a.allow_lan != b.allow_lan) put("event.lan", b.allow_lan);
    if (a.bind_address != b.bind_address || a.lan_allowed_ips != b.lan_allowed_ips || a.lan_disallowed_ips != b.lan_disallowed_ips)
        put("event.lan_update");
    if (a.ipv6 != b.ipv6 || a.unified_delay != b.unified_delay || a.tcp_concurrent != b.tcp_concurrent)
        put("event.network");
    if (a.dns_enabled != b.dns_enabled) put("event.dns", b.dns_enabled);
    else if (a.dns != b.dns) put("event.dns_list", b.dns.size());
    if (a.fake_ip != b.fake_ip) put(b.fake_ip ? "event.fake_ip" : "event.redir");
    if (a.fake_ip_range != b.fake_ip_range || a.fake_ip_filter != b.fake_ip_filter) put("event.fake_settings");
    if (a.groups != b.groups)
        put("event.groups", std::ranges::count(b.groups, true, &mihomo::Group::follow_home));
    if (a.rules != b.rules) put("event.rules", b.rules.size());
}

inline void log_prefs(Logbook& log, const Preferences& before, const Preferences& after) {
    const auto toggle = [&](std::string_view key, bool enabled) {
        log.event(LogLevel::info, "设置", [&](Language lang) { return tf(lang, key, log_detail::state(lang, enabled)); });
    };
    log_detail::file_status(log, "设置", "ui.ini", before.saved, after.saved);
    if (before.theme != after.theme || before.dark != after.dark)
        log.note(LogLevel::info, "设置", after.dark ? "event.dark" : "event.light");
    if (before.size != after.size) log.note(LogLevel::debug, "设置", "event.size");
    if (before.animations != after.animations) toggle("event.motion", after.animations);
    if (before.log_style != after.log_style)
        log.event(LogLevel::debug, "设置", [&](Language l) { return tf(l, "event.scroll", log_style_name(l, after.log_style)); });
    if (before.renderer != after.renderer)
        log.event(LogLevel::info, "设置", [&](Language lang) {
            return tf(lang, "event.use_renderer", renderer_name(lang, after.renderer));
        });
    if (before.close_to_tray != after.close_to_tray)
        log.note(LogLevel::info, "设置", after.close_to_tray ? "event.tray" : "event.exit");
    if (before.auto_update != after.auto_update) toggle("event.auto", after.auto_update);
    if (before.core_auto_update != after.core_auto_update) toggle("event.core_auto", after.core_auto_update);
    if (before.test_timeout_ms != after.test_timeout_ms)
        log.event(LogLevel::info, "设置", [&](Language l) { return tf(l, "event.timeout", after.test_timeout_ms); });
    if (after.saved && before.protection_mode != after.protection_mode)
        log.event(LogLevel::info, "设置", [&](Language lang) {
            return tf(lang, "event.guard", tr(lang, after.protection_mode == ProtectionMode::strict ?
                "settings.guard.strict" : "settings.guard.smart"));
        });
    if (before.lan_join_notice != after.lan_join_notice) toggle("event.join", after.lan_join_notice);
    if (before.lan_leave_notice != after.lan_leave_notice) toggle("event.leave", after.lan_leave_notice);
}

inline void log_checks(Logbook& log, const Home&, const Checks& before, const Checks& after) {
    if (!after.route || before.route != after.route) return;
    for (int i = 0; i < int(after.samples.size()); ++i) {
        const auto& sample = after.samples[i];
        if (!before.samples[i].result.waiting() || sample.result.waiting()) continue;
        log.event(sample.result.success() ? LogLevel::info : LogLevel::warning, "连通性", [&](Language lang) {
            const auto label = sample.result.status == SpeedStatus::timeout
                ? tf(lang, "event.test_timeout", sample.timeout_ms) : sample.result.label(lang);
            return tf(lang, "speed.log", services[i].host, label);
        });
    }
}

} // namespace fc
