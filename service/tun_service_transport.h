#pragma once
#include "tun_service_protocol.h"
#include <windows.h>
#include <chrono>
#include <thread>

namespace fc::tun_service::transport {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

struct Pipe {
    HANDLE handle = INVALID_HANDLE_VALUE;
    HANDLE event = nullptr;
    Pipe() = default;
    Pipe(const Pipe&) = delete;
    ~Pipe() {
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        if (event) CloseHandle(event);
    }
    bool open(const wchar_t* name, DWORD server_pid, Clock::time_point deadline) {
        while (Clock::now() < deadline) {
            handle = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
            if (handle != INVALID_HANDLE_VALUE) break;
            const auto error = GetLastError();
            if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND && error != ERROR_SEM_TIMEOUT) return false;
            std::this_thread::sleep_for(10ms);
        }
        if (handle == INVALID_HANDLE_VALUE) return false;
        ULONG pid = 0;
        if (!GetNamedPipeServerProcessId(handle, &pid) || !pid ||
            (server_pid && pid != server_pid)) return false;
        event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        return event != nullptr;
    }

    bool transfer(void* data, DWORD size, bool write, Clock::time_point deadline) const {
        auto* bytes = static_cast<std::uint8_t*>(data);
        while (size) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
            if (left <= 0ms || !ResetEvent(event)) return false;
            OVERLAPPED ov{};
            ov.hEvent = event;
            const bool done = write ? WriteFile(handle, bytes, size, nullptr, &ov) :
                                      ReadFile(handle, bytes, size, nullptr, &ov);
            if (!done && GetLastError() != ERROR_IO_PENDING) return false;
            DWORD count = 0;
            if (!done && WaitForSingleObject(event, static_cast<DWORD>(left.count())) != WAIT_OBJECT_0) {
                CancelIoEx(handle, &ov);
                GetOverlappedResult(handle, &ov, &count, TRUE);
                return false;
            }
            if (!GetOverlappedResult(handle, &ov, &count, FALSE) || !count) return false;
            bytes += count;
            size -= count;
        }
        return true;
    }
};

inline bool exchange(const wchar_t* name, RequestKind kind, const std::vector<std::uint8_t>& payload,
                     std::vector<std::uint8_t>& reply, DWORD server_pid,
                     std::chrono::milliseconds budget, bool legacy = false) {
    if (payload.size() > max_payload || (legacy && (kind != RequestKind::poll || !payload.empty()))) return false;
    const auto deadline = Clock::now() + budget;
    Pipe pipe;
    if (!pipe.open(name, server_pid, deadline)) return false;
    FrameHeader request;
    if (legacy) request.version = 1;
    request.kind = static_cast<std::uint32_t>(kind);
    request.size = static_cast<std::uint32_t>(payload.size());
    if (!pipe.transfer(&request, sizeof(request), true, deadline) ||
        !pipe.transfer(const_cast<std::uint8_t*>(payload.data()), request.size, true, deadline)) return false;
    FrameHeader header;
    if (!pipe.transfer(&header, sizeof(header), false, deadline) ||
        header.magic != frame_magic || header.version != request.version || header.reserved ||
        header.size > 128 * 1024 || header.kind != request.kind) return false;
    reply.resize(header.size);
    return pipe.transfer(reply.data(), header.size, false, deadline);
}

} // namespace fc::tun_service::transport
