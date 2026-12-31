#pragma once
#include "auth.h"
#include "pipe.h"
#include "wire.h"
#include "topology.h"
#include "plan.h"

#include <chrono>
#include <functional>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace fc::mcp {
namespace desktop { class WireReview; }

// One Service per desktop opt-in session. Only pass sanitized presentation
// data here, never controller objects, source YAML, credentials or callbacks
// to the live network stack.
struct Grants {
    bool traffic{}, conflicts{}, config{}, updates{}, topology{}, drafts{}, edits{}, history{};
};

enum class Phase { stopped, starting, running, stopping, failed, cleanup_required };
enum class Tun { off, on, unknown };
struct Status {
    Phase phase = Phase::stopped;
    Tun tun = Tun::unknown;
    bool protection_mode{};
    std::uint64_t applied_revision{};
    std::string running_version;
};

struct Versions {
    std::uint64_t revision{};
    std::string current, previous, latest, downloaded;
    bool busy{}, automatic{}, can_check{}, can_download{}, can_install{}, can_rollback{};
    bool operator==(const Versions&) const = default;
};

struct Traffic {
    bool core{}, available{};
    std::uint64_t down{}, up{};
    std::optional<std::uint32_t> connections;
};
enum class Decision { clear, warn, confirm, block };
struct Conflicts {
    bool observed{};
    Decision decision{};
    std::uint32_t notices{}, warnings{}, blocked{};
};
struct Node {
    std::string protocol;
    bool udp{};
};
struct Config {
    std::string mode;
    bool ipv6{}, allow_lan{}, dns_enabled{};
    std::uint32_t groups{}, rules{};
    std::vector<Node> nodes;
    std::vector<std::uint32_t> route_hops;
};

struct Snapshot {
    Status status;
    Versions versions;
    std::optional<Traffic> traffic;
    std::optional<Conflicts> conflicts;
    std::optional<Config> config;
    std::optional<topology::Snapshot> boards;
    std::optional<History> history;
};

using Clock = std::chrono::steady_clock;
struct Proposal {
    std::string ticket;
    Action action{};
    Versions preview;
    std::string target; // For download this is a hint. The updater queries latest again.
    Clock::time_point deadline;
};
enum class Outcome { pending, declined, expired, stale, submitting, submitted, rejected, unknown_result };

// start, stop, publish, pending and decide are for the trusted desktop thread.
// Pipe requests can only read published values or enqueue a proposal.
class Service final {
public:
    explicit Service(Grants grants = {}, std::function<Clock::time_point()> now = Clock::now);
    ~Service() { stop(); }
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    // Return a one-session launch secret. A stopped service is never reused.
    std::optional<std::string> start();
    void stop() noexcept;
    void publish(Snapshot snapshot);
    std::optional<Proposal> pending();
    std::optional<WirePlan> pending_plan();
    bool decline_plan(std::string_view ticket);
    // Call *only* on a human decision with a freshly sampled updater view.
    // The callback must submit the exact previewed action or return false.
    bool decide(std::string_view ticket, bool approve, const Versions& fresh,
                const std::function<bool(const Proposal&)>& submit = {});

private:
    friend class desktop::WireReview;
    bool check_review(std::string_view ticket, const std::optional<topology::Snapshot>& live, bool displayed);
    PlanState commit_plan(std::string_view ticket, const std::optional<topology::Snapshot>& live,
                          const std::function<PlanState()>& save);
    bool same_board(const std::optional<topology::Snapshot>& live) const;
    std::string handle(std::string_view line);
    void expire();
    const Grants grants_;
    const std::function<Clock::time_point()> now_;
    std::mutex mutex_;
    bool started_{}, retired_{};
    Clock::time_point published_{};
    std::optional<Snapshot> snapshot_;
    bool refresh_updates_{};
    std::uint64_t board_revision_{};
    std::optional<WirePlan> plan_;
    std::optional<Proposal> proposal_;
    Outcome outcome_{Outcome::rejected};
    std::unordered_set<std::string> requests_;
    Auth auth_;
    PipeHost pipe_;
};

} // namespace fc::mcp
