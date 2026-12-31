#pragma once

#include "home_model.h"
#include <algorithm>
#include <string_view>
#include <utility>

namespace fc {

// Positions refer to the ordered path. Node indices refer to the preview catalog.
struct ChainStep {
    int node, position;
    bool exit;
    bool operator==(const ChainStep&) const = default;
    const Endpoint& endpoint() const { return endpoints().at(node); }
    std::string label(Language lang) const {
        const auto name = endpoint_label(lang, endpoint());
        if (endpoint().subscription_node || endpoint().retired) return name;
        constexpr std::string_view divider = " · ";
        const auto pos = name.find(divider);
        return pos == std::string::npos ? name : name.substr(pos + divider.size());
    }
    std::string role(Language lang) const { return exit ? tr(lang, "home.wire.exit") : tf(lang, "home.chain.relay", position + 1); }
};

inline std::vector<int> chain_path(const Home& home) {
    if (home.selected < 0) return {};
    auto path = home.relays;
    path.push_back(home.selected);
    return path;
}

inline std::vector<ChainStep> chain_steps(const std::vector<int>& path) {
    std::vector<ChainStep> steps;
    for (int i = 0; i < int(path.size()); ++i)
        steps.push_back({path[i], i, i + 1 == int(path.size())});
    return steps;
}

// Keep the draft local until Save. Moving a step to the end makes it the exit.
struct ChainDraft {
    Home base;
    std::vector<int> path;
    int focus = -1; // -1 appends a relay immediately before the exit.
    bool operator==(const ChainDraft&) const = default;
    bool can_add() const {
        const auto& nodes = endpoints();
        for (int id = 0; id < int(nodes.size()); ++id)
            if (!nodes[id].retired && std::ranges::find(path, id) == path.end()) return true;
        return false;
    }
    std::string heading(Language lang) const {
        if (focus < 0) return can_add() ? tr(lang, "home.chain.choose") : tr(lang, "home.chain.allAdded");
        return focus + 1 == int(path.size()) ? tr(lang, "home.chain.newExit") : tf(lang, "home.chain.newRelay", focus + 1);
    }

    std::vector<ChainStep> choices() const {
        std::vector<ChainStep> items;
        for (int i = 0; i < int(endpoints().size()); ++i) {
            if (endpoints()[i].retired) continue;
            auto it = std::find(path.begin(), path.end(), i);
            items.push_back({i, it == path.end() ? -1 : int(it - path.begin()), !path.empty() && i == path.back()});
        }
        return items;
    }

    ChainDraft select(int pos) const {
        auto draft = *this;
        draft.focus = pos >= 0 && pos < int(path.size()) ? pos : -1;
        return draft;
    }

    ChainDraft choose(int node) const {
        auto draft = *this;
        if (node < 0 || node >= int(endpoints().size()) || endpoints()[node].retired) return draft;
        auto used = std::find(draft.path.begin(), draft.path.end(), node);
        if (used != draft.path.end()) {
            if (focus < 0) return draft;
            std::swap(*used, draft.path.at(focus));
        } else if (path.empty()) {
            draft.path.push_back(node);
        } else if (focus < 0) {
            draft.path.insert(draft.path.end() - 1, node);
        } else {
            draft.path.at(focus) = node;
        }
        draft.focus = -1;
        return draft;
    }

    ChainDraft move(int from, int to) const {
        auto draft = *this;
        if (from == to || from < 0 || to < 0 || from >= int(path.size()) || to >= int(path.size())) return draft;
        draft.path.erase(draft.path.begin() + from);
        draft.path.insert(draft.path.begin() + to, path[from]);
        if (focus >= 0)
            draft.focus = int(std::find(draft.path.begin(), draft.path.end(), path[focus]) - draft.path.begin());
        return draft;
    }

    ChainDraft remove(int pos) const {
        auto draft = *this;
        if (pos < 0 || pos >= int(path.size()) - 1) return draft;
        draft.path.erase(draft.path.begin() + pos);
        draft.focus = -1;
        return draft;
    }

    Home save() const {
        if (path.empty()) return base;
        return set_chain(base, {path.begin(), path.end() - 1}, path.back());
    }
};

inline ChainDraft edit_chain(const Home& home, int pos) {
    auto path = chain_path(home);
    if (pos < 0 || pos >= int(path.size())) pos = -1;
    return {home, std::move(path), pos};
}

} // namespace fc
