#include "sky_flow.h"
#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "proxy_sky.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

namespace {
using fc::SkyFlow;
using fc::SkyMode;
constexpr std::array modes{SkyMode::idle, SkyMode::proxy, SkyMode::global, SkyMode::tun, SkyMode::tun_global};

bool near(double a, double b) {
    return std::abs(a - b) <= 1e-8 * std::max({1., std::abs(a), std::abs(b)});
}

void same_motion(const SkyFlow& a, const SkyFlow& b) {
    CHECK(near(a.violet, b.violet) && near(a.rose, b.rose));
    CHECK(near(a.speed(), b.speed()));
}

void transitions() {
    CHECK(fc::sky_mode(false, false) == SkyMode::idle);
    CHECK(fc::sky_mode(false, true) == SkyMode::idle);
    CHECK(fc::sky_mode(true, false) == SkyMode::proxy);
    CHECK(fc::sky_mode(true, true) == SkyMode::global);
    for (const bool system_proxy : {false, true}) {
        CHECK(fc::sky_mode(system_proxy, false, true) == SkyMode::tun);
        CHECK(fc::sky_mode(system_proxy, true, true) == SkyMode::tun_global);
    }
    const SkyFlow idle, proxy(SkyMode::proxy), global(SkyMode::global);
    CHECK(idle.speed() > 0 && idle.speed() < proxy.speed() && proxy.speed() < global.speed());
    CHECK(near(proxy.speed(), 26.2) && near(global.speed(), 36.2));
    CHECK(near(SkyFlow(SkyMode::tun).speed(), proxy.speed() * 1.30));
    CHECK(near(SkyFlow(SkyMode::tun_global).speed(), global.speed() * 1.30));

    for (auto from : modes) for (auto to : modes) {
        SkyFlow flow(from);
        CHECK(flow.violet == (from == SkyMode::proxy || from == SkyMode::tun ? 1. : 0.));
        CHECK(flow.rose == (from == SkyMode::global || from == SkyMode::tun_global ? 1. : 0.));
        const auto start = flow;
        flow.step(to, 0.);
        same_motion(flow, start);
        CHECK(flow.distance == start.distance);

        const SkyFlow target(to);
        flow.step(to, 1. / 60.);
        if (from != to) {
            const double fraction = (flow.speed() - start.speed()) / (target.speed() - start.speed());
            CHECK(fraction > 0 && fraction < 0.1);
        }
        if (start.violet == target.violet) CHECK(near(flow.violet, start.violet));
        if (start.rose == target.rose) CHECK(near(flow.rose, start.rose));
        flow.step(to, 20.);
        same_motion(flow, target);
    }
}

void interruptions() {
    const double slow = SkyFlow{}.speed(), fast = SkyFlow(SkyMode::tun_global).speed();
    SkyFlow one_step, subdivided;
    SkyMode previous = SkyMode::idle;
    for (int i = 0; i < 600; ++i) {
        const auto target = modes[(i * 2 + 1) % modes.size()];
        // Two futures from the same point. Changing the destination must
        // preserve both the current values and their first derivatives.
        auto continued = one_step;
        auto reversed = one_step;
        constexpr double probe = 1e-6;
        continued.step(previous, probe);
        reversed.step(target, probe);
        same_motion(continued, reversed);
        CHECK(near(continued.distance, reversed.distance));
        const double instant = (reversed.distance - one_step.distance) / probe;
        CHECK(std::abs(instant - one_step.speed()) < fast * 1e-5);

        const double dt = (1 + i % 7) / 60.;
        const double before = one_step.distance;
        one_step.step(target, dt);
        for (int j = 0; j < 8; ++j) subdivided.step(target, dt / 8.);
        same_motion(one_step, subdivided);
        CHECK(near(one_step.distance, subdivided.distance));
        CHECK(one_step.violet >= -1e-9 && one_step.rose >= -1e-9);
        CHECK(one_step.violet + one_step.rose <= 1. + 1e-9);
        CHECK(one_step.speed() >= slow - 1e-9 && one_step.speed() <= fast + 1e-9);
        const double average = (one_step.distance - before) / dt;
        CHECK(average >= slow - 1e-9 && average <= fast + 1e-9);
        previous = target;
    }
    for (auto final : modes) {
        auto flow = one_step;
        flow.step(final, 20.);
        same_motion(flow, SkyFlow(final));
        CHECK(flow.distance > one_step.distance);
    }
}
} // namespace

int main() try {
    transitions();
    interruptions();
    std::cout << "PASS sky states, rapid retargeting and frame-independent travel\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
