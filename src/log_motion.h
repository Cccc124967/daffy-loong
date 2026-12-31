#pragma once

#include "logbook.h"

#include <cmath>

namespace fc {

struct LogPose {
    LogRecord entry;
    float x, y, sx, sy, opacity, trim;
};

// The animated cursor counts matching records, even after older records expire.
// This keeps its target stationary while reading history, and advances it when
// following the tail. The native scroll range always describes just the live rows.
struct LogWheel {
    std::uint64_t head = 0, tail = 0;
    float height = 0, tall = 1, range = 0, behind = 0;
    int unread = 0;
    bool direct = false;
    bool operator==(const LogWheel&) const = default;

    LogWheel sync(const std::vector<LogRecord>& rows, float viewport, float step) const {
        LogWheel next = *this;
        next.height = viewport;
        next.tall = step;
        next.range = std::max(0.f, float(rows.size()) * step - viewport);
        next.head = rows.empty() ? 0 : rows.front().id;
        if (head != next.head) {
            int added = 0;
            while (added < int(rows.size()) && rows[added].id > head) ++added;
            next.tail += added;
            if (behind > 0) {
                next.behind += added;
                next.unread = std::min(int(rows.size()), unread + added);
            }
            next.direct = false;
        }
        if (next.behind * step > next.range) {
            next.behind = next.range / step;
            next.direct = true;
        }
        if (next.behind == 0) next.unread = 0;
        return next;
    }

    LogWheel seek(float y, bool drag = false) const {
        LogWheel next = *this;
        next.behind = std::clamp(range - y, 0.f, range) / tall;
        if (next.behind < .001f) {
            next.behind = 0;
            next.unread = 0;
        }
        next.direct = drag;
        return next;
    }

    float offset() const { return std::max(0.f, range - behind * tall); }

    // One JMN layout tween drives both the transformed rows and scrollbar.
    float width() const { return 1.f + (float(tail) - behind) * 8.f; }

    float distance(float sample, bool motion) const {
        if (!motion || direct || sample < 0) return behind;
        return std::clamp(behind + (width() - sample) / 8.f, 0.f, float(Logbook::capacity));
    }

    std::vector<LogPose> visible(const std::vector<LogRecord>& rows, float sample, bool motion,
                                 float row_width = 0, float side = 0) const {
        std::vector<LogPose> result;
        if (height <= 0 || rows.empty()) return result;
        const float bottom = distance(sample, motion);
        const int first = std::max(0, int(std::floor(bottom)) - 1);
        const int end = std::min(int(rows.size()), int(std::ceil(bottom + height / tall)) + 1);
        const float half = height * .5f;
        // Depth depends only on the position on screen. Reversing direction or
        // receiving a new batch must not rescale rows before they start moving.
        const float bend = motion ? .072f : 0.f;
        // Reserve the full side travel once. Translating a constant-width row
        // keeps both edges parallel and its right inset equal to trim * (1 - r²).
        const float side_mix = motion ? std::clamp(side, 0.f, 1.f) : 0.f;
        const float trim = std::clamp(row_width * .036f, 0.f, 36.f) * side_mix;
        result.reserve(std::max(0, end - first));
        for (int i = end - 1; i >= first; --i) {
            const float center = height + (bottom - i - .5f) * tall;
            const float r = motion ? std::clamp((center - half) / half, -1.f, 1.f) : 0.f;
            const float edge = r * r * r * r;
            // Project onto a rounded face. Use the slope for foreshortening
            // and continue along the tangent just outside the clipped viewport.
            const float slope = 1.f + bend * (1.f - 5.f * edge);
            const float projected = half + half * r * (1.f + bend * (1.f - edge))
                                  + (center - half - half * r) * slope;
            // Fade and tuck the last half-row around the lip instead of
            // leaving a clipped strip of text against the header or footer.
            const float inset = std::min(projected, height - projected) / tall;
            const float u = motion ? std::clamp((.4f - inset) / .56f, 0.f, 1.f) : 0.f;
            const float curl = u * u * (3.f - 2.f * u);
            result.push_back({rows[i], trim * r * r, projected - tall * .5f,
                              1.f - (1.f - side_mix) * (.124f * edge + .105f * curl),
                              std::min(1.f, slope) * (1.f - .5f * curl),
                              (1.f - .22f * edge) * (1.f - curl), trim});
        }
        return result;
    }
};

} // namespace fc
