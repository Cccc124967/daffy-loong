#pragma once

#include <fc/core_platform.h>

namespace fc::core::win {

Result<std::unique_ptr<ImagePin>> pin_image(const std::wstring&, std::string_view, std::chrono::milliseconds);
// Synchronous native -t check in a separate kill-on-close job. Only the
// verified managed image receives the candidate configuration, via stdin.
Status validate_config(const Launch&, std::chrono::milliseconds timeout);

// Serialized by the owning platform. The executable and home must already
// have been provisioned by a trusted owner with appropriately restricted ACLs.
class Process final {
public:
    Process() noexcept;
    ~Process();
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    Status start(const Launch&, std::chrono::milliseconds timeout);
    Result<ProcessState> poll();
    Status stop(std::chrono::milliseconds timeout);
    std::uint32_t pid() const noexcept;
    std::optional<std::uint64_t> working_set() const noexcept;

private:
    friend Status validate_config(const Launch&, std::chrono::milliseconds);
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace fc::core::win
