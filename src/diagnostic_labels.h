#pragma once
#include "client_yaml.h"
#include "diagnostics.h"
#include "trace_sample.h"
#include <unordered_map>

namespace fc::diag {

// Only decorate an actual outbound reported by mihomo. The configured
// dialer-proxy path occupies a separate field: it is not packet evidence.
class PathLabels {
    using Binding = mihomo::RouteLabel;
    std::unordered_map<std::string_view, const Binding*> index_;
public:
    explicit PathLabels(const mihomo::RouteLabels* labels) {
        if (!labels) return;
        for (const auto& label : *labels) {
            const auto [it, inserted] = index_.emplace(label.alias, &label);
            if (!inserted) it->second = nullptr;
        }
    }
    void annotate(Row& row) const {
        std::string_view alias = row.outbound;
        std::string path;
        for (int count = 0; !alias.empty(); ++count) {
            auto it = index_.find(alias);
            if (count >= 32 || it == index_.end() || !it->second) return;
            const auto& node = *it->second;
            auto text = core::trace_detail::label(node.name);
            if (text.empty()) return;
            path = path.empty() ? text : text + " → " + path;
            alias = node.dialer;
        }
        row.configured = std::move(path);
    }
};
} // namespace fc::diag
