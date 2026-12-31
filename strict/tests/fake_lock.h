#pragma once
#include <fc/network_lock.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace {
using namespace fc::strict;
using namespace std::chrono_literals;

int checks = 0;
#define CHECK(...) do { ++checks; if (!(__VA_ARGS__)) throw std::runtime_error( \
    std::to_string(__LINE__) + " " #__VA_ARGS__); } while (false)

const Policy binding{LR"(C:\Core\mihomo.exe)", 24, 28, {{"192.0.2.8", 1080}, {"2001:db8::1", 8443}}};
constexpr Health good{true, true, true, true};

struct Memory {
    std::atomic<bool> base = false;
    std::atomic<int> installs = 0, removals = 0, closes = 0;
    std::atomic<bool> deny = false, fail_close = false, fail_install = false, throw_install = false,
                      lose_link = false, fail_remove = false, fail_read = false, fake_install = false;
    std::atomic<bool> fail_verify_once{}, fail_next_read{}, fake_remove{};
    std::atomic<int> close_delay_ms{}, remove_delay_ms{};
    std::mutex mutex;
    Plan active;
    void set(Plan value) {
        std::lock_guard lock(mutex);
        active = std::move(value);
    }
    Plan read() {
        std::lock_guard lock(mutex);
        return active;
    }
};

struct Simulated : Firewall {
    Memory& m;
    explicit Simulated(Memory& data) : m(data) {}
    Result<bool> present() override {
        if (m.fail_read || m.fail_next_read.exchange(false)) return {{Error::wfp_read, 1}};
        return {{}, m.base.load()};
    }
    Status ensure_base() override {
        if (m.deny) return {Error::access_denied, 5};
        m.base = !m.fake_install;
        return {};
    }
    Status close() override {
        ++m.closes;
        if (auto delay = m.close_delay_ms.exchange(0))
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        if (m.fail_close) return {Error::wfp_remove};
        m.set({});
        return {};
    }
    Status install(const Plan& plan) override {
        if (!m.base) throw std::logic_error("attempt to install before block");
        ++m.installs;
        m.set(plan); // Simulate an error even after permissions were written.
        if (m.throw_install) throw std::runtime_error("backend failed");
        if (m.fail_install) return {Error::wfp_write};
        return {};
    }
    Status audit() override {
        return m.lose_link ? Status{Error::interface_lost} : Status{};
    }
    Status remove_base() override {
        ++m.removals;
        if (!m.read().permits.empty() || m.fail_remove) return {Error::busy};
        if (!m.fake_remove) m.base = false;
        if (m.fail_verify_once.exchange(false)) m.fail_next_read = true;
        if (auto delay = m.remove_delay_ms.exchange(0))
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        return {};
    }
};

Snapshot start(NetworkLock& lock) {
    const auto state = lock.arm();
    CHECK(state.blocked());
    auto first = lock.begin(state.generation, binding);
    CHECK(first.phase == Phase::connecting && first.reason.ok());
    return first;
}

Snapshot wait_blocked(NetworkLock& lock) {
    const auto limit = std::chrono::steady_clock::now() + 4s;
    for (;;) {
        auto state = lock.snapshot();
        if (state.blocked() || std::chrono::steady_clock::now() >= limit) return state;
        std::this_thread::sleep_for(5ms);
    }
}
} // namespace
