#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fc::mcp::topology {

// Local aliases only. Never retain Home, GroupSheet, source IDs or node options
// on the pipe thread. Endpoint and step references are one-based.
struct Endpoint {
    std::string region, protocol;
    bool udp{};
    int delay_ms{}; // zero means no successful TCP measurement
    unsigned catalog_group{};
    bool local{}, retired{};
    // A stable comparison mirrors RelayPool::selected. The legacy "fastest"
    // flag preserves member order. All-retired pools keep their first member
    // for repair, even if an obsolete delay is still present.
    bool precedes(const Endpoint& other, bool fastest) const {
        if (retired != other.retired) return !retired;
        if (retired || fastest || delay_ms <= 0) return false;
        return other.delay_ms <= 0 || delay_ms < other.delay_ms;
    }
    bool operator==(const Endpoint&) const = default;
};
struct Candidate {
    unsigned endpoint{}, rank{}; // zero rank means unplugged, one is the winner
    bool operator==(const Candidate&) const = default;
};
enum class Strategy { none, fastest, latency };
struct Step {
    int upstream{-1}, downstream{-1}; // 0 is the corresponding terminal, -1 is open
    bool from_device{}, to_exit{};
    unsigned endpoint{}; // 0 for a pool without a winner
    Strategy strategy{};
    bool collapsed{};
    std::vector<Candidate> members;
    bool operator==(const Step&) const = default;
};
enum class Issue { empty_board, missing_start, missing_exit, disconnected, empty_pool, no_linked_candidates };
struct Board {
    unsigned pin{}, editing_board{}, entry_step{}, exit_step{}, pools{};
    std::vector<Step> steps;
    std::vector<Issue> issues;
    bool complete() const { return issues.empty(); }
    bool operator==(const Board&) const = default;
};

struct Snapshot {
    // Even visually identical routes must invalidate aliases when swapped.
    std::array<unsigned char, 32> identity{};
    std::vector<Endpoint> endpoints;
    std::vector<Board> custom;
    std::optional<Board> draft;
    unsigned active_board{};
    // Singles follow custom boards in the UI. Store pin order only, not an
    // additional allocated graph for each single endpoint.
    std::vector<unsigned> single_pins;
    bool operator==(const Snapshot&) const = default;
};

} // namespace fc::mcp::topology
