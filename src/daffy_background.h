#pragma once
#include <functional>
#include <memory>

namespace saya::jmn { class WindowSession; }

namespace fc {

// UI thread only. The window owns the frame subscription. The player may
// outlive the session during desktop teardown and never calls it on destruction.
class DaffyBackground {
public:
    explicit DaffyBackground(saya::jmn::WindowSession& window);
    ~DaffyBackground();
    void configure(bool enabled, bool proxy_on, bool visible, std::function<void(bool)> ready);
    void set_visible(bool visible);
private:
    struct Clip;
    void sync();
    void start(bool transition);
    void receive(Clip& clip, bool failed, bool ended);
    void clear_current();
    void clear();
    saya::jmn::WindowSession& window_;
    std::function<void(bool)> ready_;
    std::unique_ptr<Clip> current_, opening_;
    bool enabled_ = false, proxy_on_ = false, visible_ = true, failed_ = false;
};

// Installed together with the main window's native visibility monitoring.
DaffyBackground* desktop_background() noexcept;
} // namespace fc
