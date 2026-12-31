#pragma once

#include <cmath>

namespace fc {

enum class SkyMode { idle, proxy, global, tun, tun_global };

constexpr SkyMode sky_mode(bool system_proxy, bool global, bool tun = false) {
    if (tun) return global ? SkyMode::tun_global : SkyMode::tun;
    return !system_proxy ? SkyMode::idle : global ? SkyMode::global : SkyMode::proxy;
}

// Two cascaded low-pass filters give a critically damped response. Retargeting
// keeps both the visible mixture and its derivative, even on a rapid reversal.
struct SkyFlow {
    double violet, rose, distance = 0;
    explicit SkyFlow(SkyMode mode = SkyMode::idle)
        : violet(is_violet(mode)), rose(is_rose(mode)),
          violet_drive(violet), rose_drive(rose),
          velocity(target_speed(mode)), velocity_drive(velocity) {}

    double speed() const { return velocity; }

    void step(SkyMode target, double seconds) {
        if (seconds <= 0) return;
        constexpr double rate = 2.85; // 90% of a speed and color change in 1.365 s.
        const double decay = std::exp(-rate * seconds);
        const double area = (1 - decay) / rate;
        const auto advance = [&](double& value, double& drive, double goal) {
            const double delta = value - goal, lead = drive - goal;
            drive = goal + lead * decay;
            value = goal + (delta + lead * rate * seconds) * decay;
            // Exact integral of the same response, so phase doesn't depend on
            // frame rate and a speed change never teleports a star.
            return goal * seconds + delta * area + lead * (area - seconds * decay);
        };
        advance(violet, violet_drive, is_violet(target));
        advance(rose, rose_drive, is_rose(target));
        // Ease the target velocity itself. Multiplying the current speed by
        // a TUN flag here would cause a jump even if the hue hadn't changed.
        distance += advance(velocity, velocity_drive, target_speed(target));
    }

private:
    static constexpr bool is_violet(SkyMode m) { return m == SkyMode::proxy || m == SkyMode::tun; }
    static constexpr bool is_rose(SkyMode m) { return m == SkyMode::global || m == SkyMode::tun_global; }
    static constexpr double target_speed(SkyMode m) {
        if (m == SkyMode::idle) return 3.2;
        const double base = is_rose(m) ? 36.2 : 26.2;
        return m == SkyMode::tun || m == SkyMode::tun_global ? base * 1.30 : base;
    }
    double violet_drive, rose_drive, velocity, velocity_drive;
};

} // namespace fc
