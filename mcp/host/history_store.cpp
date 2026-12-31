#include "history_store.h"
#include "reply.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <map>
#include <set>
#include <utility>

namespace fc::mcp::history {
namespace {

using Path = std::filesystem::path;
using json::require;
constexpr std::size_t max_file = 16 * 1024 * 1024;
constexpr std::size_t header_size = 64 + 1; // SHA-256 of all JSON bytes, then LF.
constexpr std::size_t max_steps = 32;
constexpr std::size_t max_members = 128;
constexpr std::size_t max_nodes = 512;
constexpr std::string_view digits = "0123456789abcdef";

template<std::size_t N>
std::string hex(const std::array<UCHAR, N>& bytes) {
    std::string result;
    result.reserve(2 * N);
    for (const auto b : bytes) {
        result.push_back(digits[b >> 4]);
        result.push_back(digits[b & 15]);
    }
    return result;
}

bool lower_hex(std::string_view value, std::size_t length) {
    return value.size() == length && value.find_first_not_of(digits) == value.npos;
}

// Apply the same invariants before encoding and after decoding. Count only
// committed entries against the retention limit of their own group.
void validate(const Archive& archive) {
    const bool pending = !archive.pending_after.empty();
    if (pending) require(lower_hex(archive.pending_after, 64) && !archive.records.empty());
    std::map<std::string_view, std::size_t> committed;
    std::set<std::string_view> ids;
    std::size_t key_bytes = header_size;
    for (const auto& record : archive.records) {
        require(lower_hex(record.id, 32) && ids.insert(record.id).second && lower_hex(record.group, 64));
        if (!pending || &record != &archive.records.front()) require(++committed[record.group] <= limit);
        require(!record.steps.empty() && record.steps.size() <= max_steps);
        std::set<std::string_view> members;
        for (const auto& step : record.steps) {
            require(!step.members.empty() && step.members.size() <= max_members);
            if (step.kind == 'n') require(step.members.size() == 1 && !step.collapsed);
            else require(step.kind == 'f' || step.kind == 'l');
            require(members.size() + step.members.size() <= max_nodes);
            bool linked = false;
            for (std::string_view key : step.members) {
                if (key.starts_with('-')) key.remove_prefix(1);
                else linked = true;
                require(lower_hex(key, 64) && members.insert(key).second);
            }
            require(linked);
        }
        // Bound allocations before building the document. The final byte
        // count also includes JSON syntax, flags, timestamps and positions.
        key_bytes += record.id.size() + record.group.size() + 64 * members.size();
        require(key_bytes <= max_file);
        std::array<bool, max_steps> positioned{};
        for (const auto& p : record.positions) {
            require(p.step < record.steps.size() && !positioned[p.step]);
            require(p.x >= 0 && p.x <= 1 && p.y >= 0 && p.y <= 1);
            positioned[p.step] = true;
        }
    }
}

yyjson_mut_val* array(json::Object parent, const char* key) {
    auto result = yyjson_mut_obj_add_arr(parent.doc, parent.obj, key);
    require(result != nullptr);
    return result;
}

json::Object append(yyjson_mut_doc* doc, yyjson_mut_val* list) {
    auto item = yyjson_mut_arr_add_obj(doc, list);
    require(item != nullptr);
    return {doc, item};
}

std::string encode(const Archive& archive) {
    validate(archive);
    std::unique_ptr<yyjson_mut_doc, decltype(&yyjson_mut_doc_free)> owner(
        yyjson_mut_doc_new(nullptr), yyjson_mut_doc_free);
    const auto doc = owner.get();
    require(doc != nullptr);
    const json::Object root{doc, yyjson_mut_obj(doc)};
    require(root.obj != nullptr);
    yyjson_mut_doc_set_root(doc, root.obj);
    root.number("v", 1);
    root.text("pending_after", archive.pending_after);
    const auto records = array(root, "records");
    for (const auto& record : archive.records) {
        const auto row = append(doc, records);
        row.text("id", record.id);
        row.text("group", record.group);
        require(yyjson_mut_obj_add_uint(doc, row.obj, "saved_at_ms", record.saved_at_ms));
        row.flag("rollback", record.rollback);
        const auto steps = array(row, "steps");
        for (const auto& step : record.steps) {
            const auto item = append(doc, steps);
            item.text("kind", std::string_view(&step.kind, 1));
            item.flag("collapsed", step.collapsed);
            const auto members = array(item, "members");
            for (const auto& key : step.members)
                require(yyjson_mut_arr_add_strncpy(doc, members, key.data(), key.size()));
        }
        const auto positions = array(row, "positions");
        for (const auto& p : record.positions) {
            const auto item = append(doc, positions);
            item.number("step", p.step);
            require(yyjson_mut_obj_add_real(doc, item.obj, "x", static_cast<double>(p.x)));
            require(yyjson_mut_obj_add_real(doc, item.obj, "y", static_cast<double>(p.y)));
        }
    }
    std::size_t length = 0;
    const std::unique_ptr<char, decltype(&std::free)> bytes(
        yyjson_mut_write(doc, YYJSON_WRITE_NOFLAG, &length), std::free);
    require(bytes && length <= max_file - header_size);
    const std::string_view body(bytes.get(), length);
    auto file = digest(body);
    file.push_back('\n');
    file.append(body);
    return file;
}

// Every key in each object is mandatory. yyjson counts duplicate members,
// so the exact size and typed lookups also exclude duplicates and extra keys.
void object(const yyjson_val* value, std::size_t fields) {
    require(yyjson_is_obj(value) && yyjson_obj_size(value) == fields);
}

std::string_view text(const yyjson_val* value) {
    require(yyjson_is_str(value) && yyjson_get_len(value) <= 65);
    return {yyjson_get_str(value), yyjson_get_len(value)};
}

bool flag(const yyjson_val* row, const char* key) {
    const auto value = yyjson_obj_get(row, key);
    require(yyjson_is_bool(value));
    return yyjson_get_bool(value);
}

std::uint64_t number(const yyjson_val* row, const char* key) {
    const auto value = yyjson_obj_get(row, key);
    require(yyjson_is_uint(value));
    return yyjson_get_uint(value);
}

float coordinate(const yyjson_val* row, const char* key) {
    const auto value = yyjson_obj_get(row, key);
    require(yyjson_is_num(value));
    const auto d = yyjson_get_num(value);
    require(d >= 0 && d <= 1);
    return static_cast<float>(d);
}

template<class F>
void each(const yyjson_val* parent, const char* key, std::size_t maximum, F visit) {
    const auto list = yyjson_obj_get(parent, key);
    require(yyjson_is_arr(list) && yyjson_arr_size(list) <= maximum);
    std::size_t index, count;
    yyjson_val* item;
    yyjson_arr_foreach(list, index, count, item) { visit(item); }
}

Archive decode_archive(std::string_view bytes) {
    require(bytes.size() > header_size && bytes.size() <= max_file && bytes[64] == '\n');
    const auto body = bytes.substr(header_size);
    require(bytes.substr(0, 64) == digest(body) && body.find('\0') == body.npos);
    const std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> doc(
        yyjson_read(body.data(), body.size(), YYJSON_READ_NOFLAG), yyjson_doc_free);
    require(doc != nullptr);
    const auto root = yyjson_doc_get_root(doc.get());
    object(root, 3);
    require(number(root, "v") == 1);
    Archive result;
    result.pending_after = text(yyjson_obj_get(root, "pending_after"));
    each(root, "records", max_file / 96, [&](const yyjson_val* row) {
        object(row, 6);
        auto& record = result.records.emplace_back();
        record.id = text(yyjson_obj_get(row, "id"));
        record.group = text(yyjson_obj_get(row, "group"));
        record.saved_at_ms = number(row, "saved_at_ms");
        record.rollback = flag(row, "rollback");
        each(row, "steps", max_steps, [&](const yyjson_val* item) {
            object(item, 3);
            auto& step = record.steps.emplace_back();
            const auto kind = text(yyjson_obj_get(item, "kind"));
            require(kind.size() == 1);
            step.kind = kind.front();
            step.collapsed = flag(item, "collapsed");
            each(item, "members", max_members, [&](const yyjson_val* key) {
                step.members.emplace_back(text(key));
            });
        });
        each(row, "positions", record.steps.size(), [&](const yyjson_val* item) {
            object(item, 3);
            const auto index = number(item, "step");
            require(index < record.steps.size());
            record.positions.push_back({static_cast<unsigned>(index), coordinate(item, "x"), coordinate(item, "y")});
        });
    });
    validate(result);
    return result;
}

struct File {
    HANDLE value;
    explicit File(HANDLE handle) noexcept : value(handle) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { close(); }
    bool close() noexcept {
        return value == INVALID_HANDLE_VALUE ||
               CloseHandle(std::exchange(value, INVALID_HANDLE_VALUE)) != FALSE;
    }
};

// Only a missing file is represented by empty bytes. An existing empty file
// is corrupt and must never become permission to overwrite it.
std::string read_file(const Path& path) {
    require(path.is_absolute() && path.has_filename() && path.native().find(L'\0') == std::wstring::npos &&
            path.filename().native().find(L':') == std::wstring::npos);
    File file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        require(error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
        return {};
    }
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileType(file.value) == FILE_TYPE_DISK && GetFileInformationByHandle(file.value, &info));
    require(!(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            info.nNumberOfLinks == 1 && !info.nFileSizeHigh &&
            info.nFileSizeLow > header_size && info.nFileSizeLow <= max_file);
    std::string bytes(info.nFileSizeLow, '\0');
    DWORD got = 0;
    require(ReadFile(file.value, bytes.data(), info.nFileSizeLow, &got, nullptr) && got == info.nFileSizeLow);
    return bytes;
}

Path temporary_path(const Path& path) {
    std::array<UCHAR, 16> nonce{};
    require(BCRYPT_SUCCESS(BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG)));
    return path.parent_path() / (".fc-history-" + hex(nonce) + ".tmp");
}

class Temporary {
    Path path_;
    File file_;
    bool published_ = false;
public:
    explicit Temporary(const Path& target)
        : path_(temporary_path(target)),
          file_(CreateFileW(path_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr)) {
        // A collision does not construct a Temporary and cannot trigger deletion.
        require(file_.value != INVALID_HANDLE_VALUE);
    }
    ~Temporary() {
        if (!published_) {
            file_.close();
            DeleteFileW(path_.c_str());
        }
    }
    void write(std::string_view bytes) {
        DWORD written = 0;
        require(WriteFile(file_.value, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                written == bytes.size() && FlushFileBuffers(file_.value));
    }
    void publish(const Path& path, bool replace) {
        const DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
        require(file_.close() && MoveFileExW(path_.c_str(), path.c_str(), flags));
        published_ = true;
    }
};

} // namespace

std::string digest(std::string_view bytes) {
    std::array<UCHAR, 32> result{};
    UCHAR empty{};
    auto input = bytes.empty() ? &empty : reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data()));
    if (bytes.size() > MAXDWORD || !BCRYPT_SUCCESS(BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, input, static_cast<ULONG>(bytes.size()),
            result.data(), static_cast<ULONG>(result.size()))))
        throw std::runtime_error("History digest failed");
    return hex(result);
}

std::optional<Archive> load(const Path& path) {
    try {
        const auto bytes = read_file(path);
        if (bytes.empty()) return Archive{};
        return decode_archive(bytes);
    } catch (...) {
        return std::nullopt;
    }
}

bool store(const Path& path, const Archive& archive) {
    try {
        const auto previous = read_file(path);
        if (!previous.empty()) (void)decode_archive(previous);
        const auto next = encode(archive);
        if (next == previous) return true;
        Temporary staged(path);
        staged.write(next);
        // Refuse a changed or damaged target even if staging took a while.
        if (read_file(path) != previous) return false;
        staged.publish(path, !previous.empty());
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace fc::mcp::history
