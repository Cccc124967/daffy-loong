#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace fc::mcp {

// One local client and one request at a time. Framing only: JSON semantics
// belong to the handler. Neither construction nor destruction starts a host.
class PipeHost final {
public:
    using Handler = std::function<std::string(std::string_view)>;
    using PeerHandler = std::function<std::string(std::uint32_t, std::string_view)>;

    PipeHost();
    ~PipeHost();
    PipeHost(const PipeHost&) = delete;
    PipeHost& operator=(const PipeHost&) = delete;

    // Supply a fresh random 128-bit channel encoded as 32 lowercase hex digits.
    // The handler runs on a worker, receives a borrowed UTF-8 line and returns
    // a UTF-8 line, both without LF. It must finish without waiting on the UI.
    bool start(std::string_view channel, Handler handler);

    // Reserved public rendezvous channel. The PID comes from Windows after
    // checking the peer's token. The pairing handler must verify its process.
    bool start_pairing(PeerHandler handler);

    // Interrupts pipe I/O and joins the worker. An executing handler must
    // return on its own. Calling from the handler only requests shutdown.
    void stop() noexcept;

private:
    bool start_handler(std::string_view channel, PeerHandler handler);
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fc::mcp
