#pragma once

#include "system_proxy.h"
#include "protected_file.h"
#include <cstring>
#include <utility>

namespace fc::proxy_detail {
// The DPAPI journal is local to this Windows user. Keep the raw UTF-16
// values, including dormant proxy settings, to avoid lossy conversion.
class Journal {
public:
    explicit Journal(std::filesystem::path path) : path_(std::move(path)) {}
    bool save(const Record& record) {
        if (path_.empty()) return false;
        std::string bytes;
        protected_file::put(bytes, signature);
        protected_file::put(bytes, record.port);
        protected_file::put(bytes, record.before.flags);
        for (const auto* value : {&record.before.server, &record.before.bypass, &record.before.pac}) {
            if (value->size() > max_chars || value->find(L'\0') != value->npos) return false;
            protected_file::put(bytes, std::string_view(
                reinterpret_cast<const char*>(value->data()), value->size() * sizeof(wchar_t)));
        }
        std::error_code ec;
        std::filesystem::create_directories(path_.parent_path(), ec);
        if (ec || !lock()) return false;
        if (protected_file::write_new(path_, bytes, max_bytes)) return true;
        lock_.reset();
        return false;
    }

    bool load(std::optional<Record>& result) {
        result.reset();
        if (path_.empty()) return false;
        if (GetFileAttributesW(path_.c_str()) == INVALID_FILE_ATTRIBUTES) {
            const auto error = GetLastError();
            return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
        }
        if (!lock()) return false;
        protected_file::Blob data;
        if (protected_file::read(path_, data, max_bytes)) {
            try {
                protected_file::Input in{data.view()};
                if (in.view(signature.size()) != signature) throw protected_file::InvalidSnapshot{};
                Record record;
                record.port = static_cast<std::uint16_t>(in.number(UINT16_MAX));
                record.before.flags = static_cast<std::uint32_t>(in.number(UINT32_MAX));
                for (auto* value : {&record.before.server, &record.before.bypass, &record.before.pac}) {
                    const auto raw = in.view(max_chars * sizeof(wchar_t));
                    if (raw.size() % sizeof(wchar_t)) throw protected_file::InvalidSnapshot{};
                    value->resize(raw.size() / sizeof(wchar_t));
                    if (!raw.empty()) std::memcpy(value->data(), raw.data(), raw.size());
                    if (value->find(L'\0') != value->npos) throw protected_file::InvalidSnapshot{};
                }
                if (!in.data.empty()) throw protected_file::InvalidSnapshot{};
                result = std::move(record);
                return true;
            } catch (const protected_file::InvalidSnapshot&) {}
        }
        lock_.reset();
        return false;
    }

    bool clear() {
        if (!lock_) return false;
        const bool ok = DeleteFileW(path_.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND;
        lock_.reset();
        return ok;
    }
private:
    // The shell mutex is session-local. A second Windows session must not
    // recover a live lease held by the same account in another session.
    bool lock() {
        if (lock_) return false;
        const auto file = path_.wstring() + L".lock";
        const auto h = CreateFileW(file.c_str(), DELETE, 0, nullptr, OPEN_ALWAYS,
                                   FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        lock_.reset(h);
        return true;
    }
    static constexpr std::string_view signature = "FC-WININET-1";
    static constexpr std::size_t max_chars = 32768, max_bytes = 256 * 1024;
    std::filesystem::path path_;
    protected_file::File lock_{nullptr, CloseHandle};
};
} // namespace fc::proxy_detail
