#pragma once
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Desktop only. No raw endpoint/group IDs, credentials, names or notes.
namespace fc::mcp::history {

inline constexpr std::size_t limit = 20;

struct Step {
    char kind{}; // n: ordinary, f: fastest, l: latency
    bool collapsed{};
    std::vector<std::string> members; // digest of stable ID, '-' prefix when unplugged
    bool operator==(const Step&) const = default;
};

struct Position {
    unsigned step{}; // zero-based step, independent of the pool winner
    float x{}, y{};
    bool operator==(const Position&) const = default;
};

struct Record {
    std::string id, group; // random 128-bit history ID, digest of stable group ID
    std::uint64_t saved_at_ms{};
    bool rollback{};
    std::vector<Step> steps;
    std::vector<Position> positions;
    bool operator==(const Record&) const = default;
};

struct Archive {
    std::string pending_after; // digest of preview.ini bytes iff records.front() is staged
    std::vector<Record> records; // newest first
    bool operator==(const Archive&) const = default;
};

std::string digest(std::string_view bytes);
std::optional<Archive> load(const std::filesystem::path& path);
bool store(const std::filesystem::path& path, const Archive& archive);

} // namespace fc::mcp::history
