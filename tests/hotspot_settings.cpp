#include "hotspot_settings.h"
#include "local_ini.h"
#include "protected_value.h"
#include <iostream>
#include <stdexcept>

using namespace fc;
namespace fs = std::filesystem;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "hotspot_settings.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

int main() try {
    const auto root = fs::temp_directory_path() /
        (L"fc-hotspot 测试 " + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    constexpr auto file = ini::File::hotspot;
    CHECK(ini::path(file) == root / L"FuckingClash" / L"hotspot.ini");
    CHECK(load_hotspot() == HotspotDraft{});
    CHECK(!fs::exists(ini::path(file)));

    HotspotDraft draft{"龙龙的 Wi-Fi", "demo only=#!", true, true};
    CHECK(save_hotspot(draft).empty());
    CHECK(load_hotspot() == draft);
    auto encoded = ini::read(file).value().at("profile");
    CHECK(encoded.find(draft.ssid) == encoded.npos);
    CHECK(encoded.find(draft.passphrase) == encoded.npos);

    const auto reject = [&](const HotspotDraft& bad, std::string_view field) {
        const auto message = save_hotspot(bad);
        CHECK(message.find(field) != message.npos);
        CHECK(load_hotspot() == draft);
    };
    for (const std::string name : {"", " x", "x ", "x\n", "\xc0\xaf", "一二三四五六七八九十ABC"})
        reject({name, draft.passphrase}, "名称");
    for (const std::string key : {"", "1234567", "12345678 ", " 12345678", "12345678\n", "12345678密"})
        reject({draft.ssid, key}, "密码");
    reject({draft.ssid, std::string(64, 'a')}, "密码");
    reject({draft.ssid, std::string("12345678\0", 9)}, "密码");

    CHECK(save_hotspot({"一二三四五六七八九十AB", std::string(63, 'x')}).empty());
    CHECK(load_hotspot().ssid.size() == 32 && load_hotspot().passphrase.size() == 63);
    CHECK(save_hotspot({"X", "12345678"}).empty());
    CHECK(load_hotspot().configured);
    CHECK(save_hotspot({"", "", true, true}).empty());
    CHECK(load_hotspot() == HotspotDraft{});

    // Malformed files, foreign protected records and damaged ciphertext
    // never silently become default credentials or get replaced by a save.
    auto& changed = encoded[encoded.size() / 2];
    changed = changed == 'A' ? 'B' : 'A';
    std::string other = "fc-hooks-v1\n0\n0\n0\n0\n";
    const auto foreign = protected_value::protect(other, L"FuckingClash hooks");
    CHECK(!foreign.empty());
    for (const auto& record : {"profile=" + encoded, "profile=" + foreign, std::string("ssid=raw")}) {
        CHECK(ini::write(file, "[hotspot]\n" + record + "\n"));
        const auto original = ini::read(file);
        CHECK(!load_hotspot().readable);
        CHECK(!save_hotspot(draft).empty());
        CHECK(!save_hotspot({}).empty());
        CHECK(ini::read(file) == original);
    }
    std::cout << "Hotspot defaults, credentials, validation and damage handling passed.\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
