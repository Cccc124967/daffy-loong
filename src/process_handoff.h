#pragma once

#include <windows.h>
#include <array>
#include <charconv>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fc::handoff {
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
inline constexpr wchar_t desktop_mutex[] = L"Local\\FuckingClash.SingleInstance.v1";
constexpr DWORD startup_ms = 12000;
struct Attributes {
    LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
    ~Attributes() { if (value) DeleteProcThreadAttributeList(value); }
};

// Share only a waitable parent process handle and two handshake events.
// The child is either our updater's successor or the proxy recovery worker.
struct Peer {
    Handle process{nullptr, CloseHandle}, signal{nullptr, CloseHandle};
};
inline bool spawn(Peer& peer, const std::wstring& image, std::wstring_view option, DWORD timeout = startup_ms) {
    HANDLE process = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                         &process, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0)) return false;
    Handle parent(process, CloseHandle);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    Handle ready(CreateEventW(&sa, TRUE, FALSE, nullptr), CloseHandle);
    Handle commit(CreateEventW(&sa, TRUE, FALSE, nullptr), CloseHandle);
    if (!ready || !commit) return false;
    std::array handles{parent.get(), ready.get(), commit.get()};
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<unsigned char> storage(size);
    auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &size)) return false;
    Attributes attributes{list};
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles.data(), sizeof(handles), nullptr, nullptr)) return false;
    auto command = L"\"" + image + L"\" " + std::wstring(option);
    for (auto handle : handles) command += L" " + std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
    STARTUPINFOEXW info{};
    info.StartupInfo.cb = sizeof(info);
    info.lpAttributeList = list;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, TRUE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr,
                        &info.StartupInfo, &pi)) return false;
    Handle child(pi.hProcess, CloseHandle), thread(pi.hThread, CloseHandle);
    HANDLE signals[]{child.get(), ready.get()};
    if (WaitForMultipleObjects(2, signals, FALSE, timeout) != WAIT_OBJECT_0 + 1) return false;
    peer = {std::move(child), std::move(commit)};
    return true;
}

inline bool accept(Peer& peer, std::string_view args) {
    std::array<HANDLE, 3> handles{};
    for (auto& handle : handles) {
        const auto field = args.substr(0, args.find(' '));
        std::uintptr_t value = 0;
        if (field.empty()) return false;
        const auto end = field.data() + field.size();
        auto parsed = std::from_chars(field.data(), end, value);
        if (parsed.ec != std::errc{} || parsed.ptr != end || !value) return false;
        handle = reinterpret_cast<HANDLE>(value);
        DWORD flags = 0;
        if (!GetHandleInformation(handle, &flags) || !(flags & HANDLE_FLAG_INHERIT)) return false;
        args.remove_prefix(field.size());
        if (&handle != &handles.back() && !args.empty()) args.remove_prefix(1);
    }
    if (!args.empty() || handles[0] == handles[1] || handles[0] == handles[2] || handles[1] == handles[2]) return false;
    const DWORD pid = GetProcessId(handles[0]);
    if (!pid || pid == GetCurrentProcessId()) return false;
    Handle parent(handles[0], CloseHandle), ready(handles[1], CloseHandle), commit(handles[2], CloseHandle);
    if (!SetEvent(ready.get())) return false;
    peer = {std::move(parent), std::move(commit)};
    return true;
}
} // namespace fc::handoff
