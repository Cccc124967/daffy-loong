#include "pairing.h"
#include "auth.h"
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

#include <algorithm>
#include <cwchar>
#include <iterator>
#include <mutex>
#include <utility>

namespace fc::mcp {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

std::optional<unsigned> permissions(std::string_view csv) {
    constexpr std::string_view keys[]{"traffic", "conflicts", "config", "updates",
                                      "topology", "drafts", "edits", "history"};
    unsigned mask = 0;
    bool topology = false, needs_topology = false;
    if (csv.empty()) return mask;
    for (;;) {
        const auto comma = csv.find(',');
        const auto key = csv.substr(0, comma);
        const auto found = std::find(std::begin(keys), std::end(keys), key);
        if (found == std::end(keys)) return {};
        const auto bit = 1u << (found - std::begin(keys));
        if (mask & bit) return {};
        mask |= bit;
        if (key == "topology") topology = true;
        if (key == "drafts" || key == "edits" || key == "history") needs_topology = true;
        if (comma == csv.npos) break;
        csv.remove_prefix(comma + 1);
    }
    if (needs_topology && !topology) return {};
    return mask;
}

void erase(std::string& value) noexcept {
    if (!value.empty()) SecureZeroMemory(value.data(), value.size());
    value.clear();
}

struct Process {
    HANDLE handle = nullptr;
    Process() = default;
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    ~Process() { reset(); }
    void reset() noexcept {
        if (handle) CloseHandle(std::exchange(handle, nullptr));
    }
    bool running() const noexcept {
        return handle && WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
    }
    std::string image() const {
        std::wstring path(32768, L'\0');
        DWORD size = static_cast<DWORD>(path.size());
        if (!QueryFullProcessImageNameW(handle, 0, path.data(), &size)) return {};
        path.resize(size);
        const auto slash = path.rfind(L'\\');
        // The basename is a compatibility check only. The full path and PID
        // are displayed to the user for the actual trust decision.
        if (slash == path.npos || _wcsicmp(path.c_str() + slash + 1, L"node.exe") != 0 ||
            path.find_first_of(L"\r\n\t") != path.npos) return {};
        std::string utf8(size * 4, '\0');
        const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
            static_cast<int>(size), utf8.data(), static_cast<int>(utf8.size()), nullptr, nullptr);
        if (count <= 0) return {};
        utf8.resize(count);
        return utf8;
    }
};
} // namespace

struct Pairing::Impl {
    enum class State { stopped, listening, waiting, approved, issued, connected };
    PipeHost pipe;
    std::mutex lifecycle, mutex;
    State state = State::stopped;
    unsigned allow = 0;
    PairRequest request;
    Process client;
    std::string token, secret;

    bool alive() const {
        if (state == State::stopped) return false;
        if (state != State::connected && Clock::now() >= request.deadline) return false;
        return state == State::listening || client.running();
    }

    std::string respond(std::uint32_t pid, std::string_view line) {
        std::lock_guard lock(mutex);
        if (!alive()) return "denied";
        if (state == State::listening) {
            if (!line.starts_with("hello:") || permissions(line.substr(6)) != allow) return "denied";
            Process candidate;
            candidate.handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
            if (!candidate.running()) return "denied";
            auto image = candidate.image();
            if (image.empty() || !candidate.running()) return "denied";
            request.image = std::move(image);
            request.pid = pid;
            request.ticket = random_id();
            token = random_id();
            auto response = "pending:" + token;
            std::swap(client.handle, candidate.handle);
            state = State::waiting;
            return response;
        }
        // The process handle keeps this request bound to the original process
        // object. An unrelated client cannot redeem the UI ticket on this pipe.
        if (pid != request.pid) return "denied";
        if (line.starts_with("wait:") && line.substr(5) == token) {
            if (state == State::waiting) return "pending";
            if (state == State::approved) {
                state = State::issued;
                request.deadline = (std::min)(request.deadline, Clock::now() + 5s);
                return std::exchange(secret, std::string{});
            }
        }
        if (state == State::issued && line.starts_with("ready:") && line.substr(6) == token) {
            erase(token);
            state = State::connected;
            return "ok";
        }
        return "denied";
    }
};

Pairing::Pairing() : impl_(std::make_unique<Impl>()) {}
Pairing::~Pairing() { stop(); }

bool Pairing::start(std::string allow_csv) {
    const auto allow = permissions(allow_csv);
    if (!allow) return false;
    std::lock_guard lifecycle(impl_->lifecycle);
    std::lock_guard lock(impl_->mutex);
    if (impl_->state != Impl::State::stopped) return false;
    if (!impl_->pipe.start_pairing([this](std::uint32_t pid, std::string_view line) {
        return impl_->respond(pid, line);
    })) return false;
    impl_->allow = *allow;
    impl_->request.deadline = Clock::now() + 120s;
    impl_->state = Impl::State::listening;
    return true;
}

std::optional<PairRequest> Pairing::pending() const {
    std::lock_guard lock(impl_->mutex);
    if (impl_->state != Impl::State::waiting || !impl_->alive()) return {};
    return impl_->request;
}

bool Pairing::approve(std::string_view ticket, std::string secret) {
    struct EraseSecret {
        std::string& value;
        ~EraseSecret() { erase(value); }
    } cleanup{secret};
    std::lock_guard lock(impl_->mutex);
    if (impl_->state != Impl::State::waiting || !impl_->alive() || ticket != impl_->request.ticket ||
        secret.size() != 64 || secret.find_first_not_of("0123456789abcdef") != secret.npos) return false;
    impl_->secret.reserve(65); // Leave room for the LF added by PipeHost.
    impl_->secret.assign(secret);
    impl_->state = Impl::State::approved;
    return true;
}

bool Pairing::alive() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->alive();
}

bool Pairing::connected() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->state == Impl::State::connected && impl_->alive();
}

void Pairing::stop() noexcept {
    std::lock_guard lifecycle(impl_->lifecycle);
    {
        std::lock_guard lock(impl_->mutex);
        impl_->state = Impl::State::stopped;
        erase(impl_->secret);
        erase(impl_->token);
        impl_->client.reset();
        impl_->request = {};
    }
    impl_->pipe.stop();
}

} // namespace fc::mcp
