#include <fc/strict_hotspot.h>
#include <mutex>
#include <utility>

namespace fc::strict {

class HotspotGuard final : public hotspot::ForwardGuard {
    std::shared_ptr<NetworkLock> controller_;
    std::uint64_t generation_;
    std::uint64_t token_ = 0;
    std::mutex mutex_;
public:
    HotspotGuard(std::shared_ptr<NetworkLock> controller, std::uint64_t generation)
        : controller_(std::move(controller)), generation_(generation) {}

    // Destruction is not proof that WinRT and ICS both finished stopping.
    ~HotspotGuard() override { revoke(); }
    bool reserve(std::uint64_t tun_luid) override {
        std::lock_guard lock(mutex_);
        if (!controller_ || token_) return false;
        const auto result = controller_->reserve_hotspot(generation_, tun_luid);
        if (!result.ok()) return false;
        token_ = result.value;
        return token_ != 0;
    }
    bool allow(const hotspot::ForwardPath& path) override {
        std::lock_guard lock(mutex_);
        if (!token_) return false;
        return controller_->allow_hotspot(token_, {path.tun_luid, path.private_luid,
            path.tun_index, path.private_index, path.gateway, path.prefix});
    }
    void revoke() noexcept override {
        std::lock_guard lock(mutex_);
        if (token_) controller_->revoke_hotspot(token_, false);
    }
    void release() noexcept override {
        std::lock_guard lock(mutex_);
        if (token_) controller_->revoke_hotspot(std::exchange(token_, 0), true);
    }
};

std::shared_ptr<hotspot::ForwardGuard> make_hotspot_guard(
        std::shared_ptr<NetworkLock> controller, std::uint64_t generation) {
    return std::make_shared<HotspotGuard>(std::move(controller), generation);
}
} // namespace fc::strict
