#include "pipe.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

#include <array>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>

namespace fc::mcp {
namespace {

constexpr DWORD max_request = 64 * 1024;
constexpr DWORD max_reply = 256 * 1024;
constexpr DWORD io_timeout = 5000;

struct Handle {
    HANDLE h = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { close(); }
    explicit operator bool() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
    void close() noexcept {
        if (*this) CloseHandle(h);
        h = nullptr;
    }
};

struct Identity {
    alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    DWORD session = 0;

    bool read(HANDLE token) noexcept {
        alignas(TOKEN_USER) BYTE storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        DWORD used = 0;
        if (!GetTokenInformation(token, TokenUser, storage, sizeof(storage), &used)) return false;
        auto* user = reinterpret_cast<TOKEN_USER*>(storage);
        return IsValidSid(user->User.Sid) && CopySid(sizeof(sid), sid, user->User.Sid) &&
               GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &used);
    }
};

bool valid_line(std::string_view text, DWORD limit) noexcept {
    return !text.empty() && text.size() <= limit &&
           text.find_first_of("\0\r\n", 0, 3) == text.npos &&
           MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                               nullptr, 0) > 0;
}

struct Session {
    Handle pipe, shutdown, ready;
    Identity host;
    PipeHost::PeerHandler handler;

    bool create(std::string_view channel) {
        Handle token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.h) || !host.read(token.h))
            return false;
        alignas(DWORD) BYTE storage[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE]{};
        auto* acl = reinterpret_cast<ACL*>(storage);
        SECURITY_DESCRIPTOR sd{};
        if (!InitializeAcl(acl, sizeof(storage), ACL_REVISION) ||
            !AddAccessAllowedAce(acl, ACL_REVISION, FILE_GENERIC_READ | FILE_GENERIC_WRITE, host.sid) ||
            !InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorOwner(&sd, host.sid, FALSE) ||
            !SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) ||
            !SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) return false;

        shutdown.h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ready.h = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!shutdown || !ready) return false;
        std::wstring name = L"\\\\.\\pipe\\FuckingClash.MCP.";
        name.append(channel.begin(), channel.end());
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), &sd, FALSE};
        // A single handle survives client disconnects. A second server cannot
        // slip into a close/re-create gap or attach another instance.
        pipe.h = CreateNamedPipeW(name.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 16 * 1024, io_timeout, &security);
        return static_cast<bool>(pipe);
    }

    bool stopping() const noexcept { return WaitForSingleObject(shutdown.h, 0) != WAIT_TIMEOUT; }

    // A zero deadline is used only for the idle listener. After cancellation,
    // reap the operation before freeing its OVERLAPPED or its caller's buffer.
    bool finish(OVERLAPPED& op, ULONGLONG deadline, DWORD& bytes) const noexcept {
        const auto now = GetTickCount64();
        const DWORD wait = !deadline ? INFINITE : deadline <= now ? 0 : static_cast<DWORD>(deadline - now);
        const HANDLE events[]{shutdown.h, ready.h};
        if (WaitForMultipleObjects(2, events, FALSE, wait) == WAIT_OBJECT_0 + 1) {
            if (GetOverlappedResult(pipe.h, &op, &bytes, FALSE)) return true;
            if (GetLastError() != ERROR_IO_INCOMPLETE) return false;
        }
        CancelIoEx(pipe.h, &op);
        GetOverlappedResult(pipe.h, &op, &bytes, TRUE);
        return false;
    }

    bool connect() const noexcept {
        OVERLAPPED op{};
        op.hEvent = ready.h;
        if (!ResetEvent(ready.h)) return false;
        if (ConnectNamedPipe(pipe.h, &op)) return true;
        const auto error = GetLastError();
        DWORD ignored = 0;
        return error == ERROR_PIPE_CONNECTED || (error == ERROR_IO_PENDING && finish(op, 0, ignored));
    }

    bool transfer(bool writing, char* data, DWORD size, ULONGLONG deadline, DWORD& bytes) const noexcept {
        if (stopping() || GetTickCount64() >= deadline || !ResetEvent(ready.h)) return false;
        OVERLAPPED op{};
        op.hEvent = ready.h;
        DWORD immediate = 0;
        const BOOL done = writing ? WriteFile(pipe.h, data, size, &immediate, &op)
                                  : ReadFile(pipe.h, data, size, &immediate, &op);
        if (done) {
            if (!GetOverlappedResult(pipe.h, &op, &bytes, FALSE)) return false;
        } else if (GetLastError() != ERROR_IO_PENDING || !finish(op, deadline, bytes)) return false;
        return bytes && bytes <= size && !stopping() && GetTickCount64() < deadline;
    }

    bool receive(std::string& line) const {
        const auto deadline = GetTickCount64() + io_timeout;
        std::array<char, 4096> buffer;
        for (;;) {
            DWORD bytes = 0;
            if (!transfer(false, buffer.data(), static_cast<DWORD>(buffer.size()), deadline, bytes)) return false;
            const std::string_view part(buffer.data(), bytes);
            const auto lf = part.find('\n');
            if (lf != part.npos && lf + 1 != part.size()) return false;
            const auto content = part.substr(0, lf);
            if (content.size() > max_request - line.size()) return false;
            line.append(content);
            if (lf != part.npos) return valid_line(line, max_request);
        }
    }

    bool authenticate() noexcept {
        // Impersonation uses the security context of the most recently read
        // message. Never run caller code, allocate or throw while impersonating.
        if (!ImpersonateNamedPipeClient(pipe.h)) return false;
        Handle token;
        Identity client;
        const bool ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.h) &&
                        client.read(token.h) && client.session == host.session && EqualSid(client.sid, host.sid);
        if (!RevertToSelf()) {
            // Retire this dedicated worker without dispatching this or any
            // further request if its security context cannot be restored.
            SetEvent(shutdown.h);
            return false;
        }
        return ok;
    }

    void serve() {
        ULONG session = 0;
        if (!GetNamedPipeClientSessionId(pipe.h, &session) || session != host.session) return;
        std::string request;
        if (!receive(request) || !authenticate() || stopping()) return;
        ULONG pid = 0;
        if (!GetNamedPipeClientProcessId(pipe.h, &pid) || !pid) return;
        auto reply = handler(pid, request);
        struct EraseReply {
            std::string& line;
            ~EraseReply() { if (!line.empty()) SecureZeroMemory(line.data(), line.size()); }
        } erase{reply};
        if (!valid_line(reply, max_reply) || stopping()) return;
        reply.push_back('\n');
        const auto deadline = GetTickCount64() + io_timeout;
        for (std::size_t sent = 0; sent < reply.size();) {
            DWORD bytes = 0;
            if (!transfer(true, reply.data() + sent, static_cast<DWORD>(reply.size() - sent), deadline, bytes))
                return;
            sent += bytes;
        }
        // DisconnectNamedPipe discards unread bytes; FlushFileBuffers could
        // block indefinitely. Wait for the peer to close after reading LF,
        // or discard a second request. This wait is also cancellable.
        char extra;
        DWORD ignored = 0;
        transfer(false, &extra, 1, GetTickCount64() + io_timeout, ignored);
    }

    void run() noexcept {
        while (!stopping()) {
            if (connect()) {
                try { serve(); } catch (...) { /* close this connection only */ }
            } else {
                const DWORD error = GetLastError();
                if (stopping() || (error != ERROR_NO_DATA && error != ERROR_BROKEN_PIPE)) break;
            }
            if (!DisconnectNamedPipe(pipe.h) && GetLastError() != ERROR_PIPE_NOT_CONNECTED) break;
        }
        pipe.close();
    }
};

} // namespace

struct PipeHost::Impl {
    std::mutex mutex;
    std::condition_variable stopped;
    std::shared_ptr<Session> active;
    std::thread worker;
    std::thread::id owner{};
};

PipeHost::PipeHost() : impl_(std::make_unique<Impl>()) {}
PipeHost::~PipeHost() {
    stop();
    // Only a handler destroying its own host cannot join. The worker owns
    // its Session and never dereferences the destroyed PipeHost.
    if (impl_->worker.joinable()) impl_->worker.detach();
}

bool PipeHost::start(std::string_view channel, Handler handler) {
    if (!handler || channel.size() != 32 || channel.find_first_not_of("0123456789abcdef") != channel.npos)
        return false;
    try {
        return start_handler(channel, [fn = std::move(handler)](std::uint32_t, std::string_view line) {
            return fn(line);
        });
    } catch (...) {
        return false;
    }
}

bool PipeHost::start_pairing(PeerHandler handler) {
#ifdef FC_MCP_OFFLINE
    return handler && start_handler("Pair.v1.Test", std::move(handler));
#else
    return handler && start_handler("Pair.v1", std::move(handler));
#endif
}

bool PipeHost::start_handler(std::string_view channel, PeerHandler handler) {
    try {
        auto session = std::make_shared<Session>();
        session->handler = std::move(handler);
        std::lock_guard lock(impl_->mutex);
        if (impl_->active || !session->create(channel)) return false;
        impl_->worker = std::thread([session] { session->run(); });
        impl_->owner = impl_->worker.get_id();
        impl_->active = std::move(session);
        return true;
    } catch (...) {
        return false;
    }
}

void PipeHost::stop() noexcept {
    std::shared_ptr<Session> session;
    std::unique_lock lock(impl_->mutex);
    session = impl_->active;
    if (!session) return;
    SetEvent(session->shutdown.h);
    if (impl_->owner == std::this_thread::get_id()) return;
    if (!impl_->worker.joinable()) {
        impl_->stopped.wait(lock, [&] { return impl_->active != session; });
        return;
    }
    auto worker = std::move(impl_->worker);
    lock.unlock();
    worker.join();
    lock.lock();
    impl_->active.reset();
    impl_->owner = {};
    lock.unlock();
    impl_->stopped.notify_all();
}

} // namespace fc::mcp
