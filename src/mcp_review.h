#pragma once

#include "i18n.h"
#include <string>
#include <vector>

namespace fc {

// A display-only snapshot. Never re-resolve a candidate against a newer
// catalog while the user is looking at an older ticket.
struct McpMemberPreview {
    int number{};
    std::string zh, en;
    bool linked{}, selected{};
    bool operator==(const McpMemberPreview&) const = default;
};

struct McpHopPreview {
    bool exit{}, pool{}, ordered{}, collapsed{};
    std::vector<McpMemberPreview> members;
    bool operator==(const McpHopPreview&) const = default;

    std::string heading(Language lang, int number) const {
        return tf(lang, exit ? "mcpReview.exit" : "mcpReview.hop", number);
    }

    std::string strategy(Language lang) const {
        return tr(lang, ordered ? "mcpReview.order" : "mcpReview.delay") + " · " +
               tr(lang, collapsed ? "mcpReview.collapsed" : "mcpReview.expanded");
    }

    std::string candidates(Language lang) const {
        std::string lines;
        for (const auto& member : members) {
            if (!lines.empty()) lines += '\n';
            if (pool) {
                lines += tr(lang, member.selected ? "mcpReview.selected" :
                                  member.linked ? "mcpReview.connected" : "mcpReview.detached");
                lines += "  ";
            }
            lines += "#" + std::to_string(member.number) + "  ";
            lines += resolve_language(lang) == Language::zh ? member.zh : member.en;
        }
        return lines;
    }
};

struct McpRoutePreview {
    std::vector<McpHopPreview> hops;
    bool operator==(const McpRoutePreview&) const = default;
};

struct McpReview {
    enum class Kind { create, edit, restore, check, download, install, rollback };
    std::string ticket;
    int seconds = 0;
    bool wire = false;
    Kind kind = Kind::check;
    std::string name, selection_zh, selection_en;
    bool selected{}, keep_exit{};
    McpRoutePreview before, after;
    std::string current, target;
    bool operator==(const McpReview&) const = default;

    std::string action(Language lang) const {
        switch (kind) {
        case Kind::create: return tf(lang, "mcpReview.create", name);
        case Kind::edit: return tf(lang, "mcpReview.edit", name);
        case Kind::restore: return tf(lang, "mcpReview.restore", name);
        case Kind::check: return tr(lang, "mcpReview.check");
        case Kind::download: return tr(lang, "mcpReview.download");
        case Kind::install: return tr(lang, "mcpReview.install");
        case Kind::rollback: return tr(lang, "mcpReview.rollback");
        }
        return {};
    }

    std::string impact(Language lang) const {
        const auto& selection = resolve_language(lang) == Language::zh ? selection_zh : selection_en;
        switch (kind) {
        case Kind::create: return tf(lang, "mcpReview.switch", selection);
        case Kind::edit:
        case Kind::restore: return selected ? tr(lang, "mcpReview.active") : tf(lang, "mcpReview.inactive", selection);
        case Kind::check: return tr(lang, "mcpReview.checkHint");
        case Kind::download: return tr(lang, "mcpReview.downloadHint");
        case Kind::install: return tr(lang, "mcpReview.installHint");
        case Kind::rollback: return tr(lang, "mcpReview.rollbackHint");
        }
        return {};
    }

    std::string versions(Language lang) const {
        const auto unknown = tr(lang, "mcpReview.unknown");
        auto text = tf(lang, "mcpReview.current", current.empty() ? unknown : current);
        if (kind != Kind::check) {
            text += '\n';
            text += tf(lang, kind == Kind::download ? "mcpReview.reference" : "mcpReview.target",
                       target.empty() ? unknown : target);
        }
        return text;
    }
};

} // namespace fc
