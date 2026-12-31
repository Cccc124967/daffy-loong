#include "yaml_tree.h"

#include <iomanip>
#include <sstream>

namespace fc::mihomo {
namespace {
using detail::Item;
using detail::Reader;
using detail::View;
struct Unsafe {};

View token(View text, const Item& node) {
    return text.substr(node.begin, node.end - node.begin);
}

// Construct just the changed fields. In particular, switching a feature off
// must not delete its dormant settings. A missing field is materialized only
// when explicitly edited or needed by a newly enabled feature.
std::string changes(const Item& root, const Profile& a, const Profile& b, const FormCoverage& coverage) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::boolalpha;
    const auto strings = [&](View indent, View key, const std::vector<std::string>& values) {
        out << indent << key << (values.empty() ? ": []\n" : ":\n");
        for (const auto& v : values) out << indent << "  - " << std::quoted(v) << '\n';
    };
    if (a.mixed_port_set != b.mixed_port_set || (b.mixed_port_set && a.mixed_port != b.mixed_port))
        out << "mixed-port: " << (b.mixed_port_set ? b.mixed_port : 0) << '\n';
    if (a.mode != b.mode) out << "mode: " << b.mode << '\n';
    if (a.log_level != b.log_level) out << "log-level: " << b.log_level << '\n';
    if (a.ipv6 != b.ipv6) out << "ipv6: " << b.ipv6 << '\n';
    if (a.unified_delay != b.unified_delay) out << "unified-delay: " << b.unified_delay << '\n';
    if (a.tcp_concurrent != b.tcp_concurrent) out << "tcp-concurrent: " << b.tcp_concurrent << '\n';
    if (a.allow_lan != b.allow_lan) out << "allow-lan: " << b.allow_lan << '\n';
    const bool lan_on = !a.allow_lan && b.allow_lan;
    if (a.bind_address != b.bind_address || (lan_on && !root.find("bind-address")))
        out << "bind-address: " << std::quoted(b.bind_address) << '\n';
    if (a.lan_allowed_ips != b.lan_allowed_ips || (lan_on && !root.find("lan-allowed-ips")))
        strings("", "lan-allowed-ips", b.lan_allowed_ips);
    if (a.lan_disallowed_ips != b.lan_disallowed_ips ||
        (lan_on && !b.lan_disallowed_ips.empty() && !root.find("lan-disallowed-ips")))
        strings("", "lan-disallowed-ips", b.lan_disallowed_ips);
    if (coverage.text_only[0] && !out.view().empty()) throw Unsafe{};

    const auto* dns = root.find("dns");
    const auto missing = [&](View key) { return !dns || !dns->find(key); };
    const bool dns_on = b.dns_enabled && !a.dns_enabled;
    const bool fake_on = b.fake_ip && (dns_on || !a.fake_ip);
    if (a.dns_enabled != b.dns_enabled || a.fake_ip != b.fake_ip || a.dns != b.dns ||
        a.fake_ip_range != b.fake_ip_range || a.fake_ip_filter != b.fake_ip_filter) {
        if (coverage.text_only[1]) throw Unsafe{};
        out << "dns:\n";
        if (a.dns_enabled != b.dns_enabled) out << "  enable: " << b.dns_enabled << '\n';
        if (a.fake_ip != b.fake_ip || (dns_on && missing("enhanced-mode")))
            out << "  enhanced-mode: " << (b.fake_ip ? "fake-ip" : "redir-host") << '\n';
        if (a.dns != b.dns || (dns_on && missing("nameserver"))) strings("  ", "nameserver", b.dns);
        if (a.fake_ip_range != b.fake_ip_range || (fake_on && missing("fake-ip-range")))
            out << "  fake-ip-range: " << std::quoted(b.fake_ip_range) << '\n';
        if (a.fake_ip_filter != b.fake_ip_filter || (fake_on && missing("fake-ip-filter")))
            strings("  ", "fake-ip-filter", b.fake_ip_filter);
    }

    // Stable Home IDs, alias chains and follow-home groups may change without
    // changing every exported list. Compare the actual generated sections.
    if (a.nodes != b.nodes || a.groups != b.groups || a.routes != b.routes ||
        a.home_target != b.home_target || a.rules != b.rules) {
        const auto before = yaml(a), after = yaml(b);
        const auto x = Reader(before).parse(), y = Reader(after).parse();
        int tab = 1;
        for (auto key : {"proxies", "proxy-groups", "rules"}) {
            ++tab;
            const auto& field = y.require(key);
            if (token(before, x.require(key)) == token(after, field)) continue;
            if (coverage.text_only[tab]) throw Unsafe{};
            out << View(after).substr(field.key_begin, field.end - field.key_begin) << '\n';
        }
    }
    return std::move(out).str();
}

struct Edit {
    std::size_t begin, end;
    std::string value;
};

// Edits use byte offsets in the unmodified document. Preserve scalar spelling,
// comments and list layout everywhere that the source and form still agree.
class Patcher {
    View source, delta, newline;
    std::vector<Edit> edits;

    std::string indent(std::size_t begin) const {
        auto line = source.substr(0, begin).find_last_of("\r\n") + 1;
        if (!line && source.starts_with("\xef\xbb\xbf")) line = 3;
        if (line > begin || begin - line > 1024) throw Unsafe{};
        return std::string(begin - line, ' ');
    }

    // The delta is generated locally. Its keys are fixed identifiers, and
    // every dynamic scalar is already escaped and safe inside flow syntax.
    std::string entry(const Item& child, bool map, bool flow, const std::string& pad) const {
        std::string prefix;
        if (map) {
            prefix = child.key + ":";
            if (!flow && !child.children.empty()) prefix += std::string(newline) + pad + "  ";
            else prefix += ' ';
        } else if (!flow) prefix = "- ";
        return prefix + render(child, flow, pad + "  ");
    }

    std::string render(const Item& node, bool flow, const std::string& pad) const {
        if (node.kind == YAML_SCALAR_EVENT || node.children.empty())
            return std::string(token(delta, node));
        const bool map = node.kind == YAML_MAPPING_START_EVENT;
        std::string value;
        if (flow) value += map ? '{' : '[';
        bool first = true;
        for (const auto& c : node.children) {
            if (!first) value += flow ? ", " : std::string(newline) + pad;
            first = false;
            value += entry(c, map, flow, pad);
            if (value.size() > max_import_bytes) throw Unsafe{};
        }
        if (flow) value += map ? '}' : ']';
        return value;
    }

    void append(const Item& parent, const std::vector<const Item*>& additions) {
        if (additions.empty()) return;
        const bool map = parent.kind == YAML_MAPPING_START_EVENT;
        const auto pad = parent.flow ? std::string{} : indent(parent.begin);
        auto pos = parent.children.empty() ? parent.begin + 1 : parent.children.back().end;
        if (!parent.flow) pos = std::min(source.find_first_of("\r\n", pos), source.size());
        std::string value;
        for (const auto* c : additions) {
            if (!parent.flow) value += std::string(newline) + pad;
            else if (!parent.children.empty() || !value.empty()) value += ", ";
            value += entry(*c, map, parent.flow, pad);
            if (value.size() > max_import_bytes) throw Unsafe{};
        }
        edits.push_back({pos, pos, std::move(value)});
    }

    // A contiguous insertion/deletion should not reassign each following
    // row's comment or normalize its quotes (especially the final MATCH).
    bool splice(const Item& existing, const Item& desired) {
        const auto& x = existing.children;
        const auto& y = desired.children;
        const auto n = std::min(x.size(), y.size());
        if (!n || x.size() == y.size()) return false;
        std::size_t i = 0;
        while (i < n && matches(x[i], y[i], false)) ++i;
        if (i == x.size()) return false; // handled by append
        for (std::size_t j = 1; j <= n - i; ++j)
            if (!matches(x[x.size() - j], y[y.size() - j], false)) return false;

        auto pos = x[i].begin;
        const auto pad = existing.flow ? std::string{} : indent(existing.begin);
        if (!existing.flow) {
            const auto line = source.substr(0, pos).find_last_of("\r\n") + 1;
            const auto lead = source.substr(line, pos - line);
            if (!lead.starts_with(pad + "- ") || lead.find_first_not_of(' ', pad.size() + 1) != View::npos)
                return false;
            pos = line + pad.size();
        }
        if (x.size() < y.size()) {
            std::string value;
            for (auto j = i; j < i + y.size() - n; ++j) {
                value += entry(y[j], false, existing.flow, pad);
                value += existing.flow ? ", " : std::string(newline) + pad;
                if (value.size() > max_import_bytes) throw Unsafe{};
            }
            edits.push_back({pos, pos, std::move(value)});
        } else {
            const auto after = i + x.size() - n;
            auto last = x[after - 1].end;
            if (existing.flow) {
                if (after < x.size()) last = x[after].begin;
                else pos = x[i - 1].end;
            } else {
                // Keep inline comments as standalone comments. Otherwise
                // remove the preceding line break rather than leave a gap.
                const auto tail = source.find_first_not_of(" \t", last);
                if (tail == View::npos || source[tail] == '\r' || source[tail] == '\n') {
                    pos -= pad.size();
                    if (pos && source[pos - 1] == '\n') --pos;
                    if (pos && source[pos - 1] == '\r') --pos;
                }
            }
            edits.push_back({pos, last, {}});
        }
        return true;
    }

    // Only root and DNS are partial maps. The other three sections are
    // complete lists and may be modified only if the form owns them.
    void merge(const Item& existing, const Item& desired, bool partial) {
        if (existing.decorated || (!partial && existing.protected_tree)) throw Unsafe{};
        const bool map = desired.kind == YAML_MAPPING_START_EVENT;
        if (partial && (!map || existing.kind != desired.kind)) throw Unsafe{};
        if (existing.kind == desired.kind) {
            if (map && (partial || std::ranges::all_of(existing.children,
                                 [&](const Item& c) { return desired.find(c.key) != nullptr; }))) {
                std::vector<const Item*> added;
                for (const auto& c : desired.children) {
                    if (auto* child = existing.find(c.key)) merge(*child, c, partial && c.key == "dns");
                    else added.push_back(&c);
                }
                append(existing, added);
                return;
            }
            if (desired.kind == YAML_SEQUENCE_START_EVENT && splice(existing, desired)) return;
            if (desired.kind == YAML_SEQUENCE_START_EVENT && existing.children.size() <= desired.children.size()) {
                std::vector<const Item*> added;
                for (std::size_t i = 0; i < desired.children.size(); ++i) {
                    if (i < existing.children.size()) merge(existing.children[i], desired.children[i], false);
                    else added.push_back(&desired.children[i]);
                }
                append(existing, added);
                return;
            }
            if (desired.kind == YAML_SCALAR_EVENT && existing.text == desired.text) return;
        }
        // A shrinking list or a changed group shape may need a new value.
        // Restrict replacement to its token range, not the enclosing key.
        std::string value;
        if (existing.kind == YAML_SCALAR_EVENT || existing.flow) {
            if (existing.begin == existing.end) value += ' ';
            value += render(desired, true, {});
        } else {
            if (desired.children.empty()) value += "  "; // an indentless sequence becomes []
            value += render(desired, false, indent(existing.begin));
        }
        edits.push_back({existing.begin, existing.end, std::move(value)});
    }

    bool matches(const Item& actual, const Item& desired, bool partial) const {
        if (actual.kind != desired.kind || (!partial && actual.children.size() != desired.children.size()))
            return false;
        if (desired.kind == YAML_SCALAR_EVENT) return actual.text == desired.text;
        for (std::size_t i = 0; i < desired.children.size(); ++i) {
            const auto& c = desired.children[i];
            const auto* node = desired.kind == YAML_MAPPING_START_EVENT ? actual.find(c.key) : &actual.children[i];
            if (!node || !matches(*node, c, partial && c.key == "dns")) return false;
        }
        return true;
    }

public:
    Patcher(View src, View diff) : source(src), delta(diff),
        newline(src.find("\r\n") != View::npos ? "\r\n" : "\n") {}

    std::string apply(const Item& root) {
        const auto desired = Reader(delta).parse();
        merge(root, desired, true);
        // Children are patched before their parents. Preserve this order if
        // both mappings grow at the same end-of-line position.
        std::stable_sort(edits.begin(), edits.end(), [](const Edit& a, const Edit& b) { return a.begin < b.begin; });
        std::string result;
        std::size_t from = 0;
        for (const auto& edit : edits) {
            if (edit.begin < from || edit.end > source.size()) throw Unsafe{};
            result += source.substr(from, edit.begin - from);
            result += edit.value;
            from = edit.end;
            if (result.size() > max_import_bytes) throw Unsafe{};
        }
        result += source.substr(from);
        if (!matches(Reader(result).parse(), desired, true)) throw Unsafe{};
        return result;
    }
};
} // namespace

std::optional<std::string> patch_yaml(std::string_view source, const Profile& base,
                                      const Profile& next, const FormCoverage& coverage) try {
    if (!validate(next).empty()) return {};
    const auto root = Reader(source).parse();
    if (root.kind != YAML_MAPPING_START_EVENT) return {};
    const auto diff = changes(root, base, next, coverage);
    if (diff.empty()) return std::string(source);
    return Patcher(source, diff).apply(root);
} catch (const detail::Invalid&) {
    return {};
} catch (const Unsafe&) {
    return {};
}
} // namespace fc::mihomo
