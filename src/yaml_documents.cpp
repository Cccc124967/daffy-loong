#include "yaml_documents.h"
#include "yaml_import.h"
#include "local_ini.h"
#include "platform_text.h"

#include <array>

namespace fc {
namespace {
namespace fs = std::filesystem;
constexpr std::array names{"daily", "work", "gaming", "whitelist"};

fs::path directory() {
    auto base = ini::path(ini::File::ui);
    if (base.empty()) return {};
    return base.parent_path() / "profiles";
}

// Display names never become path components. A custom name round-trips
// without depending on the Windows code page or filename case folding.
std::string filename(const ConfigDemo& plans, int i) {
    const int id = plans.sample_ids.at(i);
    if (id >= 0) return std::string(names.at(id)) + ".yaml";
    std::string key = "plan-";
    for (unsigned char ch : plans.names.at(i)) {
        constexpr auto hex = "0123456789abcdef";
        key += hex[ch / 16];
        key += hex[ch % 16];
    }
    return key + ".yaml";
}
std::string decode_name(const fs::path& path) {
    const auto& native = path.native();
    if (native.size() < 12 || native.size() > 138 || native.size() % 2) return {};
    std::string leaf;
    for (const auto c : native) {
        if (static_cast<unsigned>(c) > 127) return {};
        leaf += static_cast<char>(c);
    }
    if (!leaf.starts_with("plan-") || !leaf.ends_with(".yaml")) return {};
    auto hex = [](char c) {
        return c >= '0' && c <= '9' ? int(c - '0') :
               c >= 'a' && c <= 'f' ? int(c - 'a') + 10 : -1;
    };
    std::string name;
    for (size_t i = 5; i < leaf.size() - 5; i += 2) {
        int hi = hex(leaf[i]), lo = hex(leaf[i + 1]);
        if (hi < 0 || lo < 0 || hi < 2 || (hi == 7 && lo == 15)) return {};
        name.push_back(char(hi * 16 + lo));
    }
    return ConfigDemo::valid_name(name) ? name : std::string{};
}

bool safe_dir(const fs::path& dir) {
#ifdef __APPLE__
    struct stat info{};
    return ::lstat(dir.c_str(), &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == ::geteuid()
        && (info.st_mode & 0022) == 0;
#else
    auto flags = GetFileAttributesW(dir.c_str());
    return flags != INVALID_FILE_ATTRIBUTES && (flags & FILE_ATTRIBUTE_DIRECTORY) &&
           !(flags & FILE_ATTRIBUTE_REPARSE_POINT);
#endif
}

bool safe_profiles(const fs::path& folder) {
    return !folder.empty() && safe_dir(folder.parent_path()) && safe_dir(folder);
}

bool move_profile(const fs::path& from, const fs::path& to, bool replace) {
#ifdef __APPLE__
    return mac_storage::publish(from, to, replace);
#else
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (replace) flags |= MOVEFILE_REPLACE_EXISTING;
    return MoveFileExW(from.c_str(), to.c_str(), flags) != FALSE;
#endif
}

bool missing(const fs::path& path) {
#ifdef __APPLE__
    struct stat info{};
    return ::lstat(path.c_str(), &info) != 0 && errno == ENOENT;
#else
    return GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
#endif
}

enum class Read { missing, failed, ok };
Read read(const fs::path& path, std::string& bytes) {
#ifdef __APPLE__
    const auto status = mac_storage::read(path, bytes, mihomo::max_import_bytes);
    if (status == mac_storage::Read::missing) return Read::missing;
    return status == mac_storage::Read::ok ? Read::ok : Read::failed;
#else
    // Inspect the same open file we read. An editor can replace the path
    // between a separate attribute check and an ordinary stream open.
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ? Read::missing : Read::failed;
    struct Close { HANDLE file; ~Close() { CloseHandle(file); } } close{file};
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow > mihomo::max_import_bytes)
        return Read::failed;
    std::string data(size_t(info.nFileSizeLow) + 1, '\0');
    DWORD count = 0;
    if (!ReadFile(file, data.data(), DWORD(data.size()), &count, nullptr) || count != info.nFileSizeLow)
        return Read::failed;
    data.resize(count);
    bytes = std::move(data);
    return Read::ok;
#endif
}

bool unchanged(const fs::path& path, const std::string* expected) {
    std::string bytes;
    const auto state = read(path, bytes);
    return expected ? state == Read::ok && *expected == bytes : state == Read::missing;
}

// A missing built-in file normally means "use the template". Keep an explicit
// deletion marker, otherwise deleting a built-in would resurrect it on launch.
// The selected file is an identifier only. No INI value is ever used as a path.
bool write_index(const ConfigDemo& plans) {
    std::string text = "[profiles]\nselected=" + filename(plans, plans.selected) + "\n";
    for (int id = 0; id < int(names.size()); ++id) {
        const auto it = std::ranges::find(plans.sample_ids, id);
        text += std::string(names[id]) + "=";
        text += it == plans.sample_ids.end() ? "removed" : "name:" + plans.names[it - plans.sample_ids.begin()];
        text += '\n';
    }
    return ini::write(ini::File::profiles, text);
}

// Check for an external editor before renaming or deleting a profile.
// A damaged file is removable only if fully readable
// and byte-identical to the one originally loaded.
bool file_matches(const ConfigDemo& plans, const fs::path& folder) {
    if (folder.empty()) return false;
    if (!safe_profiles(folder)) {
#ifdef __APPLE__
        return missing(folder) && !plans.document();
#else
        if (GetFileAttributesW(folder.c_str()) != INVALID_FILE_ATTRIBUTES) return false;
        const auto error = GetLastError();
        return (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) && !plans.document();
#endif
    }
    const auto* doc = plans.document();
    return unchanged(folder / filename(plans, plans.selected), doc ? &doc->text : nullptr);
}
}

fs::path profile_watch_directory() {
    const auto folder = directory();
    if (folder.empty()) return {};
#ifdef __APPLE__
    if (!mac_storage::ensure(folder.parent_path()) || !mac_storage::ensure(folder)) return {};
#else
    std::error_code ec;
    fs::create_directories(folder.parent_path(), ec);
    if (ec || !safe_dir(folder.parent_path())) return {};
    fs::create_directory(folder, ec);
    if (ec || !safe_dir(folder)) return {};
#endif
    return folder;
}

bool profile_changed(const ConfigDemo& plans) {
    return !file_matches(plans, directory());
}

bool remember_profile(const ConfigDemo& plans) {
    return ini::read(ini::File::profiles).has_value() && write_index(plans);
}

std::string profile_file_label(const ConfigDemo& plans) {
    return (fs::path("profiles") / filename(plans, plans.selected)).string();
}

void load_yaml_documents(ConfigDemo& plans) {
    const auto folder = directory();
    if (folder.empty()) return;
    const auto index = ini::read(ini::File::profiles).value_or(ini::Fields{});
    const auto initial = filename(plans, plans.selected);
    const bool available = safe_profiles(folder);
    // Keep template slots temporarily so create() can inherit the same
    // catalog even if the user removed all four built-ins.
    for (int i = 0; i < int(names.size()); ++i) {
        const auto it = index.find(names[i]);
        if (it == index.end()) continue;
        if (it->second == "removed") {
            if (!available || missing(folder / filename(plans, i)))
                plans.names[i].clear();
        } else if (it->second.starts_with("name:")) {
            const auto label = it->second.substr(5);
            // A user may have reused another template's name after renaming
            // or removing that template. Restore all aliases before comparing.
            if (ConfigDemo::valid_name(label)) plans.names[i] = label;
        }
    }
    auto latest = fs::file_time_type::min();
    std::error_code ec;
    std::vector<std::string> custom;
    if (available) {
        for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
            if (auto name = decode_name(it->path().filename()); !name.empty())
                custom.push_back(std::move(name));
        }
    }
    std::ranges::sort(custom);
    for (const auto& name : custom) plans.create(name);
    plans.form_original.clear();
    for (int i = int(names.size()) - 1; i >= 0; --i)
        if (plans.names[i].empty()) plans.erase_row(i);
    if (plans.names.front().empty()) plans.names.front() = tr(Language::zh, "config.sample.daily");
    int selected = 0, preferred = -1;
    for (int i = 0; i < int(plans.names.size()); ++i) {
        const auto leaf = filename(plans, i);
        if (leaf == initial && latest == fs::file_time_type::min()) selected = i;
        if (index.contains("selected") && index.at("selected") == leaf) preferred = i;
        if (!available) continue;
        auto path = folder / leaf;
        std::string text;
        const auto state = read(path, text);
        if (state == Read::missing) continue;
        auto parsed = mihomo::import_yaml(text, plans.profiles[i]);
        if (state != Read::ok || !parsed.ok()) {
            // Never substitute a template for the real document. A complete
            // UTF-8 source may be repaired explicitly in the raw editor.
            plans.profiles[i] = {};
            auto& doc = plans.documents[i];
            doc.invalid = true;
            doc.repairable = state == Read::ok && text.find('\0') == text.npos &&
                platform_text::utf8(text);
            if (doc.repairable) doc.text = std::move(text);
            continue;
        }
        plans.profiles[i] = std::move(parsed.profile);
        plans.documents[i] = {std::move(text), plans.profiles[i], parsed.coverage};
        auto time = fs::last_write_time(path, ec);
        if (!ec && time > latest) { latest = time; selected = i; }
    }
    plans.select(preferred >= 0 ? preferred : selected);
}

DesktopPreview load_desktop_session(Home home, const std::vector<Endpoint>& nodes) {
    DesktopPreview session(std::move(home), nodes);
    load_yaml_documents(session.config);
    session.show_saved_routes(nodes);
    return session;
}

YamlWrite::~YamlWrite() {
    if (!pending.empty()) platform_text::remove_file(pending);
}

std::string YamlWrite::prepare_external(const ConfigDemo& plans, Language lang) {
    if (external || !pending.empty()) return tr(lang, "yaml.stale");
    const auto folder = directory();
    if (!safe_profiles(folder)) return tr(lang, "yaml.read_error");
    const auto path = folder / filename(plans, plans.selected);
    std::string bytes;
    if (read(path, bytes) != Read::ok) return tr(lang, "yaml.read_error");
    auto parsed = mihomo::import_yaml(bytes, plans.profile());
    if (!parsed.ok()) return parsed.error;
    index = plans.selected;
    base = plans.yaml;
    document = {std::move(bytes), std::move(parsed.profile), parsed.coverage};
    destination = path;
    external = true;
    return {};
}

std::string YamlWrite::prepare(const ConfigDemo& plans, const std::string& text, Language lang,
                               bool overwrite_external) {
    if (external || !pending.empty()) return tr(lang, "yaml.stale");
    if (plans.invalid_file() && (!plans.can_repair() || text == plans.yaml))
        return tr(lang, "yaml.read_error");
    auto parsed = mihomo::import_yaml(text, plans.profile());
    if (!parsed.ok()) return parsed.error;
    index = plans.selected;
    base = plans.yaml;
    document = {text, std::move(parsed.profile), parsed.coverage};
    const auto folder = profile_watch_directory();
    const auto failure = tr(lang, "yaml.write_error");
    if (folder.empty()) return failure;
    destination = folder / filename(plans, index);
    disk_snapshot.reset();
    std::string bytes;
    const auto state = read(destination, bytes);
    if (state == Read::failed || bytes.find('\0') != bytes.npos || !platform_text::utf8(bytes))
        return tr(lang, "yaml.disk_changed");
    if (state == Read::ok) disk_snapshot = std::move(bytes);
    // Explicit GUI edits may supersede an earlier external change, never one
    // that happened while the core was validating or applying this write.
    const auto* doc = plans.document();
    if (!overwrite_external && (doc ? disk_snapshot != doc->text : disk_snapshot.has_value()))
        return tr(lang, "yaml.disk_changed");
#ifdef __APPLE__
    pending = mac_storage::stage(destination, text);
    if (pending.empty()) return failure;
#else
    auto temp = destination;
    temp += std::format(".tmp.{}.{}", GetCurrentProcessId(), GetTickCount64());
    HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return failure;
    DWORD written = 0;
    bool ok = WriteFile(file, text.data(), DWORD(text.size()), &written, nullptr) &&
              written == text.size() && FlushFileBuffers(file);
    if (!CloseHandle(file) || !ok) {
        platform_text::remove_file(temp);
        return failure;
    }
    pending = std::move(temp);
#endif
    return {};
}

std::string YamlWrite::commit(const ConfigDemo& plans, Language lang) {
    if ((!external && pending.empty()) || index != plans.selected || base != plans.yaml ||
        destination != directory() / filename(plans, index)) return tr(lang, "yaml.stale");
    const auto* expected = external ? &document.text : (disk_snapshot ? &*disk_snapshot : nullptr);
    if (!safe_profiles(destination.parent_path()) || !unchanged(destination, expected))
        return tr(lang, "yaml.disk_changed");
    if (external) return {};
    if (!move_profile(pending, destination, disk_snapshot.has_value())) return tr(lang, "yaml.write_error");
    pending.clear();
    return {};
}

void YamlWrite::accept(ConfigDemo& plans) const {
    plans.documents[index] = document;
    plans.update(document.baseline);
}

std::string create_profile(ConfigDemo& plans, const std::string& name, Language lang) {
    auto next = plans;
    if (auto issue = next.create(name); !issue.empty()) return issue;
    YamlWrite write;
    if (auto issue = write.prepare(next, next.yaml, lang); !issue.empty()) return issue;
    if (!remember_profile(next)) return tr(lang, "config.profile.index_error");
    if (auto issue = write.commit(next, lang); !issue.empty()) {
        write_index(plans);
        return issue;
    }
    write.accept(next);
    plans = std::move(next);
    return {};
}

std::string rename_profile(ConfigDemo& plans, const std::string& name, Language lang) {
    const int row = plans.selected;
    if (name == plans.display_name(lang, row) || name == plans.names[row]) return {};
    if (auto issue = plans.check_name(name, row); !issue.empty()) return issue;
    const auto folder = directory();
    if (!file_matches(plans, folder)) return tr(lang, "yaml.disk_changed");
    auto next = plans;
    next.names[row] = name;
    if (!remember_profile(next)) return tr(lang, "config.profile.index_error");
    // Move the original bytes without serializing drafts or dropping any
    // unrecognized YAML. Never replace a competing file at the new name.
    if (plans.document() && plans.sample_ids[row] < 0 &&
        !move_profile(folder / filename(plans, row), folder / filename(next, row), false)) {
        write_index(plans);
        return tr(lang, "config.profile.rename_error");
    }
    plans = std::move(next);
    return {};
}

std::string delete_profile(ConfigDemo& plans, Language lang) {
    if (plans.names.size() == 1) return tr(lang, "config.profile.last");
    const auto folder = directory();
    if (!file_matches(plans, folder)) return tr(lang, "yaml.disk_changed");
    auto next = plans;
    next.erase_row(plans.selected);
    if (!remember_profile(next)) return tr(lang, "config.profile.index_error");
    if (plans.document() && !platform_text::remove_file(folder / filename(plans, plans.selected))) {
        write_index(plans);
        return tr(lang, "config.profile.delete_error");
    }
    plans = std::move(next);
    return {};
}
} // namespace fc
