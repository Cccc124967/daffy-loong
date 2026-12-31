#pragma once
#ifdef __APPLE__
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <string_view>
#include <utility>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fc::mac_storage {
namespace fs = std::filesystem;

inline fs::path root() {
    if (const auto* custom = std::getenv("DAFFY_LOONG_DATA_DIR"))
        return custom[0] == '/' && custom[1] ? fs::path(custom) : fs::path{};
    const auto* home = std::getenv("HOME");
    if (!home || home[0] != '/' || !home[1]) return {};
    return fs::path(home) / "Library/Application Support/daffy-loong";
}

inline bool ensure(const fs::path& dir) {
    if (dir.empty() || !dir.is_absolute() || dir == dir.root_path()) return false;
    std::error_code ec;
    const auto created = fs::create_directories(dir, ec);
    if (ec) return false;
    struct stat st{};
    if (::lstat(dir.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid()) return false;
    // An explicitly supplied existing directory may be shared with other apps.
    // Never change its permissions. Refuse it if other users could replace files.
    return created ? ::chmod(dir.c_str(), 0700) == 0 : (st.st_mode & 0022) == 0;
}

enum class Read { ok, missing, failed, limit };
inline Read read(const fs::path& src, std::string& out, std::size_t limit, bool private_file = true) {
    if (!src.is_absolute() || src.native().find('\0') != std::string::npos) return Read::failed;
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    auto path = src.native();
#ifdef O_NOFOLLOW_ANY
    // Files imported by path may be refreshed in the background later.
    if (!private_file) {
        // Use the canonical spelling of the system's /tmp and /var links,
        // without resolving any links inside a user-chosen directory.
        if (path.starts_with("/tmp/") || path.starts_with("/var/")) path.insert(0, "/private");
        // Darwin rejects the two no-follow modes together (EINVAL).
        // O_NOFOLLOW_ANY covers both ancestors and the leaf.
        flags = (flags & ~O_NOFOLLOW) | O_NOFOLLOW_ANY;
    }
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) return errno == ENOENT ? Read::missing : Read::failed;
    struct Close { int fd; ~Close() { ::close(fd); } } close{fd};
    struct stat st{};
    if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) return Read::failed;
    if (private_file && (st.st_uid != ::geteuid() || st.st_nlink != 1)) return Read::failed;
    if (!private_file) {
        struct statfs fsinfo{};
        if (::fstatfs(fd, &fsinfo) || !(fsinfo.f_flags & MNT_LOCAL)) return Read::failed;
    }
    if (static_cast<std::uintmax_t>(st.st_size) > limit) return Read::limit;
    std::string bytes(static_cast<std::size_t>(st.st_size), '\0');
    for (std::size_t pos = 0; pos < bytes.size();) {
        const auto n = ::read(fd, bytes.data() + pos, bytes.size() - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return Read::failed;
        pos += static_cast<std::size_t>(n);
    }
    char tail;
    if (::read(fd, &tail, 1) != 0) return Read::failed;
    out = std::move(bytes);
    return Read::ok;
}

// A staging file is readable only by the current user, even under umask 000.
// Never expose half a subscription, key or YAML document at its final path.
inline fs::path stage(const fs::path& dest, std::string_view data) {
    if (dest.empty() || !ensure(dest.parent_path())) return {};
    auto tmp = dest.string() + ".tmp.XXXXXX";
    const int fd = ::mkstemp(tmp.data());
    if (fd < 0) return {};
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    while (!data.empty()) {
        const auto n = ::write(fd, data.data(), data.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        data.remove_prefix(static_cast<std::size_t>(n));
    }
    const bool ok = data.empty() && ::fsync(fd) == 0;
    if (::close(fd) || !ok) { ::unlink(tmp.c_str()); return {}; }
    return fs::path(tmp);
}

inline bool publish(const fs::path& temp, const fs::path& dest, bool replace) {
    if (replace) return ::rename(temp.c_str(), dest.c_str()) == 0;
    return ::renamex_np(temp.c_str(), dest.c_str(), RENAME_EXCL) == 0;
}

inline bool write(const fs::path& dest, std::string_view data, bool replace) {
    const auto temp = stage(dest, data);
    if (temp.empty()) return false;
    if (publish(temp, dest, replace)) return true;
    ::unlink(temp.c_str());
    return false;
}

// A backend mismatch must also block replacement of an INI value (including
// the "clear password" action), not just fail to decrypt the old ciphertext.
#if defined(FC_MAC_DEVELOPMENT_KEYFILE) && FC_MAC_DEVELOPMENT_KEYFILE
inline constexpr std::string_view protection_marker = "DLDEV001";
#else
inline constexpr std::string_view protection_marker = "DLKEY001";
#endif
inline bool compatible_protection(bool claim = false) {
    const auto dir = root();
    if (dir.empty()) return false;
    const auto file = dir / ".key-policy";
    std::string value;
    auto status = read(file, value, protection_marker.size());
    if (status == Read::missing) {
        if (!claim) return true;
        if (write(file, protection_marker, false)) return true;
        // Another process may have won the initial exclusive publication.
        status = read(file, value, protection_marker.size());
    }
    return status == Read::ok && value == protection_marker;
}
} // namespace fc::mac_storage
#endif
