#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace fc::mcp {

struct PairRequest {
    std::string ticket; // Local UI only, never sent to the peer.
    std::string image;  // Absolute path of the peer process in UTF-8.
    std::uint32_t pid = 0;
    std::chrono::steady_clock::time_point deadline;
};

// One explicit desktop approval per client process. The desktop owns the
// private service and must stop it on revocation or when alive() becomes false.
class Pairing final {
public:
    Pairing();
    ~Pairing();
    Pairing(const Pairing&) = delete;
    Pairing& operator=(const Pairing&) = delete;

    bool start(std::string allow_csv);
    std::optional<PairRequest> pending() const;
    bool approve(std::string_view ticket, std::string secret);
    bool alive() const;
    bool connected() const;
    void stop() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fc::mcp
