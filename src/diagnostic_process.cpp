#include "diagnostic_process.h"
#include <array>
#include <memory>
#include <filesystem>
#include <thread>
#include <chrono>
#ifdef _WIN32
#include <windows.h>
#else
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace fc::diag {
namespace fs = std::filesystem;
namespace {
#ifdef _WIN32
struct Handle {
    HANDLE value{};
    void reset() { if (value) CloseHandle(value); value = nullptr; }
    ~Handle() { reset(); }
};
struct Child {
    Handle process;
    bool exited = false;
    ~Child() {
        if (!exited && process.value) {
            TerminateProcess(process.value, 1);
            WaitForSingleObject(process.value, 1000);
        }
    }
};
#else
struct Pipe {
    int ends[2]{-1,-1};
    bool open() {
        if (::pipe(ends)) return false;
        for (int fd : ends) if (fd <= STDERR_FILENO || fcntl(fd, F_SETFD, FD_CLOEXEC)) return false;
        return true;
    }
    void reset(int i) { if (ends[i] >= 0) close(ends[i]); ends[i] = -1; }
    ~Pipe() { reset(0); reset(1); }
};
struct Child {
    pid_t pid = -1;
    ~Child() {
        if (pid > 0) {
            kill(pid, SIGKILL);
            while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
};
#endif
} // namespace

std::string exchange(std::string_view request, const std::function<bool()>& tick) {
    if (request.size() > 1200 || !tick()) return {};
    std::array<char, 193> output{};
#ifdef _WIN32
    std::wstring path(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), DWORD(path.size()));
    if (!n || n >= path.size()) return {};
    path.resize(n);
    const auto exe = fs::path(path).parent_path() / L"daffy-probe.exe";
    const DWORD flags = GetFileAttributesW(exe.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES || (flags & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) return {};
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    Handle input, write, read, result;
    if (!CreatePipe(&input.value, &write.value, &security, 4096) ||
        !CreatePipe(&read.value, &result.value, &security, 4096) ||
        !SetHandleInformation(write.value, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(read.value, HANDLE_FLAG_INHERIT, 0)) return {};
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = input.value;
    si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = result.value;
    SIZE_T size{};
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    if (!size) return {};
    auto storage = std::make_unique<unsigned char[]>(size);
    si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.get());
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size)) return {};
    const std::unique_ptr<_PROC_THREAD_ATTRIBUTE_LIST, decltype(&DeleteProcThreadAttributeList)> cleanup(si.lpAttributeList, DeleteProcThreadAttributeList);
    HANDLE inherited[]{input.value, result.value};
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherited, sizeof(inherited), nullptr, nullptr)) return {};
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"daffy-probe.exe";
    if (!CreateProcessW(exe.c_str(), cmd, nullptr, nullptr, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                        nullptr, exe.parent_path().c_str(), &si.StartupInfo, &pi)) return {};
    Child child{{pi.hProcess}};
    CloseHandle(pi.hThread);
    input.reset();
    result.reset();
    DWORD count{};
    if (!WriteFile(write.value, request.data(), DWORD(request.size()), &count, nullptr) ||
        count != request.size()) return {};
    write.reset();
    for (;;) {
        const auto status = WaitForSingleObject(child.process.value, 40);
        if (status == WAIT_OBJECT_0) break;
        if (status != WAIT_TIMEOUT || !tick()) return {};
    }
    child.exited = true;
    DWORD code{}, available{};
    if (!GetExitCodeProcess(child.process.value, &code) || code ||
        !PeekNamedPipe(read.value, nullptr, 0, nullptr, &available, nullptr) ||
        !available || available >= output.size() ||
        !ReadFile(read.value, output.data(), available, &count, nullptr) || count != available) return {};
    return {output.data(), count};
#else
    std::uint32_t n = 0;
    _NSGetExecutablePath(nullptr, &n);
    if (!n || n > 65536) return {};
    std::string path(n, '\0');
    if (_NSGetExecutablePath(path.data(), &n)) return {};
    const auto exe = fs::canonical(path.c_str()).parent_path() / "daffy-probe";
    if (!fs::is_regular_file(fs::symlink_status(exe))) return {};
    Pipe input, result;
    if (!input.open() || !result.open()) return {};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return {};
    const auto cleanup = std::unique_ptr<posix_spawn_file_actions_t, decltype(&posix_spawn_file_actions_destroy)>(
        &actions, posix_spawn_file_actions_destroy);
    if (posix_spawn_file_actions_adddup2(&actions, input.ends[0], STDIN_FILENO) ||
        posix_spawn_file_actions_adddup2(&actions, result.ends[1], STDOUT_FILENO) ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)) return {};
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) return {};
    const auto unlock = std::unique_ptr<posix_spawnattr_t, decltype(&posix_spawnattr_destroy)>(&attr, posix_spawnattr_destroy);
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT)) return {};
    char name[] = "daffy-probe";
    char env_path[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
    char* env[]{env_path, nullptr};
    char* argv[]{name, nullptr};
    pid_t pid;
    if (posix_spawn(&pid, exe.c_str(), &actions, &attr, argv, env)) return {};
    Child child{pid};
    result.reset(1);
    if (::write(input.ends[1], request.data(), request.size()) != ssize_t(request.size())) return {};
    input.reset(0);
    input.reset(1);
    int status{};
    for (;;) {
        const auto done = waitpid(pid, &status, WNOHANG);
        if (done == pid) { child.pid = -1; break; }
        if (done < 0 && errno != EINTR) { child.pid = -1; return {}; }
        if (!tick()) return {};
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return {};
    const auto count = ::read(result.ends[0], output.data(), output.size());
    if (count <= 0 || size_t(count) >= output.size()) return {};
    return {output.data(), size_t(count)};
#endif
}
} // namespace fc::diag
