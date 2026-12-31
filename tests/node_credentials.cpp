#include "node_credentials.h"
#include "node_draft.h"
#include "local_ini.h"
#include "shadowsocks.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <vector>

// No transport or proxy runtime is needed. All paths below are resolved
// after redirecting LOCALAPPDATA to a fresh directory for this process.
namespace {
using namespace fc;
namespace fs = std::filesystem;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
using Files = std::map<fs::path, std::string>;
Files snapshot() {
    Files files;
    for (const auto& item : fs::directory_iterator(ini::path(ini::File::catalog).parent_path())) {
        CHECK(item.is_regular_file());
        std::ifstream input(item.path(), std::ios::binary);
        CHECK(input);
        auto& data = files[item.path()];
        data.assign(std::istreambuf_iterator<char>(input), {});
        CHECK(!data.empty() && !input.bad());
    }
    return files;
}

fs::path secret_path(const Endpoint& node) {
    const auto suffix = node.credential_version.empty() ? "" : "-" + node.credential_version;
    return ini::path(ini::File::catalog).parent_path() / ("node-" + node.id + suffix + ".bin");
}

void replace_bytes(const fs::path& path, const std::string& bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    file.close();
    CHECK(file);
}

NodeDraft draft_for(const std::string& protocol) {
    auto draft = NodeDraft::manual().with_protocol(protocol);
    draft.name = "测试 " + protocol;
    draft.options.server = "fixture.example.org";
    if (draft.account_auth()) draft.username = "测试账号-Ω-42";
    draft.credential = draft.uuid() ? "09adbf00-325e-428a-910e-8eb7400ff9ab" : "  测试口令-ä#=?:@+%\\  ";
    return draft;
}

void check_shadowsocks_ciphers() {
    const auto& ciphers = shadowsocks_ciphers();
    CHECK(ciphers.size() == 34);
    CHECK(ciphers.front() == NodeOptions{}.cipher && ciphers.back() == "none");
    CHECK(ciphers[0] == "aes-128-gcm" && ciphers[1] == "aes-256-gcm" && ciphers[2] == "chacha20-ietf-poly1305");
    std::set<std::string> expected{
        "aes-128-gcm-siv", "aes-256-gcm-siv", "chacha20-ietf", "chacha20", "xchacha20",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "rabbit128-poly1305", "aegis-128l", "aegis-256", "aez-384", "deoxys-ii-256-128", "rc4-md5", "none"
    };
    for (std::string bits : {"128", "192", "256"}) {
        for (const char* mode : {"-ctr", "-cfb", "-gcm", "-ccm"}) expected.insert("aes-" + bits + mode);
        expected.insert("lea-" + bits + "-gcm");
    }
    auto options = draft_for("Shadowsocks").options;
    for (const auto& cipher : ciphers) {
        CHECK(expected.erase(cipher) == 1);
        options.cipher = cipher;
        CHECK(node_problem("Shadowsocks", options).empty());
    }
    CHECK(expected.empty());

    const auto plain = draft_for("Shadowsocks");
    for (const auto& cipher : ciphers) {
        auto selected = plain.with_cipher(cipher);
        if (selected.key_bytes() == 16) selected.credential = "AAECAwQFBgcICQoLDA0ODw==";
        if (selected.key_bytes() == 32) selected.credential = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        CHECK(selected.problem(true).empty());
        CHECK(plain.with_cipher(cipher).credential == plain.credential);
        if (!cipher.starts_with("2022-")) continue;
        CHECK(!plain.with_cipher(cipher).problem(true).empty());
        auto invalid = selected;
        invalid.credential[0] = '!';
        CHECK(!invalid.problem(true).empty());
        invalid.credential = selected.credential.substr(1);
        CHECK(!invalid.problem(true).empty());
        invalid.credential = selected.credential + ":";
        CHECK(!invalid.problem(true).empty());
        invalid.credential += selected.credential;
        CHECK(invalid.problem(true).empty() == cipher.starts_with("2022-blake3-aes-"));
    }
    auto typed = plain;
    typed.credential = "demo-only";
    CHECK(typed.with_cipher("2022-blake3-aes-256-gcm").credential == typed.credential);
}

// Build the expected values independently in each process. Only an ASCII
// temporary directory name and a verification mode cross the command line.
std::vector<NodeDraft> fixtures() {
    std::vector<NodeDraft> drafts;
    for (const auto* protocol : {"VLESS", "Trojan", "Shadowsocks", "Hysteria2", "HTTP", "HTTPS", "SOCKS5"})
        drafts.push_back(draft_for(protocol));
    auto reality = draft_for("VLESS").with_reality(true);
    reality.name = "VLESS Reality";
    reality.options.sni = "target.invalid";
    reality.transport.public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    reality.transport.short_id = "0123456789abcdef";
    reality.transport.fingerprint = "firefox";
    reality.transport.vision = true;
    drafts.push_back(reality);
    auto ws = draft_for("Trojan").with_network("WebSocket");
    ws.name = "Trojan WS";
    ws.transport.ws_path = "/fixture-private-ws?auth=01234";
    ws.transport.ws_host = "edge.invalid:8443";
    drafts.push_back(ws);
    auto grpc = draft_for("VLESS").with_network("gRPC");
    grpc.name = "VLESS gRPC";
    grpc.transport.grpc_service = "fixture-private-grpc";
    drafts.push_back(grpc);
    auto ss = draft_for("Shadowsocks");
    ss.name = "SS XChaCha20";
    ss.options.cipher = "xchacha20-ietf-poly1305";
    drafts.push_back(ss);
    ss.name = "SS 2022 AES";
    ss.options.cipher = "2022-blake3-aes-128-gcm";
    ss.credential = "AAECAwQFBgcICQoLDA0ODw==";
    drafts.push_back(ss);
    ss.name = "SS 2022 ChaCha20";
    ss.options.cipher = "2022-blake3-chacha20-poly1305";
    ss.credential = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    drafts.push_back(ss);
    auto second = draft_for("SOCKS5");
    second.name = "Second SOCKS5";
    second.credential = "different-secret-123";
    drafts.push_back(second);
    for (const auto* protocol : {"SOCKS5", "HTTP", "HTTPS"}) {
        auto anonymous = draft_for(protocol);
        anonymous.name += " anonymous";
        anonymous.username.clear();
        anonymous.credential.clear();
        drafts.push_back(anonymous);
    }
    return drafts;
}

const Endpoint& by_name(const std::string& name) {
    const auto found = std::ranges::find(endpoints(), name, &Endpoint::name);
    CHECK(found != endpoints().end());
    return *found;
}

void check_public(std::string_view text, const NodeDraft& draft) {
    for (const auto* key : {&draft.username, &draft.credential, &draft.transport.ws_path, &draft.transport.grpc_service,
                            &draft.transport.public_key, &draft.transport.short_id}) {
        if (!key->empty()) CHECK(text.find(ini::trim(*key)) == text.npos);
    }
}

void verify_node(const Home& home, const NodeDraft& draft, bool missing = false) {
    const auto& node = by_name(draft.name);
    CHECK(node.source == local_source && node.name == draft.name && node.protocol == draft.protocol);
    CHECK(node.options.server == draft.options.server && node.options.port == draft.options.port);
    const auto fields = ini::read(ini::File::catalog);
    CHECK(fields);
    if (draft.shadowsocks()) {
        CHECK(node.options.cipher == draft.options.cipher);
        CHECK(fields->at(node.id + ".cipher") == draft.options.cipher);
    }
    const auto auth = fields->find(node.id + ".auth");
    const auto saved = local_credentials(node);
    if (draft.credential.empty()) {
        CHECK(!node.has_credentials && !saved && auth == fields->end() && !fs::exists(secret_path(node)));
    } else {
        CHECK(node.has_credentials && auth != fields->end() && auth->second == "dpapi-v1");
        if (missing) {
            CHECK(!saved && !fs::exists(secret_path(node)));
            return;
        }
        CHECK(saved);
        CHECK(saved->username == draft.username);
        CHECK(saved->password == (draft.uuid() ? "" : draft.credential));
        CHECK(saved->uuid == (draft.uuid() ? draft.credential : ""));
        CHECK(saved->transport == draft.transport);
        const auto edit = NodeDraft::edit(node, home.catalog_revision);
        CHECK(edit.transport == draft.transport && edit.username.empty() && edit.credential.empty());
        CHECK(fs::is_regular_file(secret_path(node)));
        for (const auto& [path, bytes] : snapshot()) {
            check_public(path.filename().string(), draft);
            check_public(bytes, draft);
        }
        check_public(config_text(home), draft);
        for (const auto* text : {&node.id, &node.name, &node.code, &node.protocol, &node.options.server,
                                 &node.options.network, &node.options.cipher, &node.options.sni})
            check_public(*text, draft);
    }
}

void check_transport() {
    auto d = draft_for("VLESS").with_reality(true);
    CHECK(!d.problem(true).empty());
    d.options.sni = "target.invalid";
    d.transport.public_key = "wrong";
    CHECK(!d.problem(true).empty());
    d.transport.public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    d.transport.short_id = "00z0";
    CHECK(!d.problem(true).empty());
    d.transport.short_id = "aaa";
    CHECK(!d.problem(true).empty());
    d.transport.short_id = "0000";
    d.transport.vision = true;
    CHECK(d.problem(true).empty() && d.toggle_tls().transport == NodeTransport{});
    CHECK(d.with_protocol("Trojan").transport == NodeTransport{});
    d = d.with_network("WebSocket");
    CHECK(!d.transport.vision);
    d.transport.ws_path = "no-slash";
    CHECK(!d.problem(true).empty());
    d.transport.ws_path = "/ok";
    d.transport.ws_host = "host.invalid\r\nheader: x";
    CHECK(!d.problem(true).empty());
    d = d.with_network("gRPC");
    CHECK(d.transport.ws_path.empty() && d.transport.ws_host.empty() && d.problem(true).empty());
    d.transport.grpc_service = "bad service";
    CHECK(!d.problem(true).empty());
}

void save(Home& home, const NodeDraft& draft) {
    const auto before = endpoints().size();
    CHECK(draft.problem(true).empty());
    home = add_local(home, draft);
    CHECK(home.saved && catalog_problem().empty() && endpoints().size() == before + 1);
    CHECK(load_home() == home);
    verify_node(home, draft);
}

void verify_cold(std::string_view directory, bool missing) {
    // Never try the caller's real profile, even if invoked manually.
    constexpr std::string_view prefix = "fc-node-auth-";
    CHECK(directory.starts_with(prefix) && directory.size() > prefix.size());
    CHECK(directory.find_first_not_of("0123456789-", prefix.size()) == directory.npos);
    const auto root = fs::temp_directory_path() / directory;
    const auto catalog = root / "FuckingClash" / "catalog.ini";
    CHECK(ini::path(ini::File::catalog) == catalog);
    CHECK(fs::is_directory(root) && fs::is_directory(catalog.parent_path()));
    CHECK(fs::is_regular_file(root / ".node-test") && fs::is_regular_file(catalog));
    const auto home = load_home();
    CHECK(home.saved && catalog_problem().empty());
    const auto& legacy = by_name("Legacy");
    CHECK(legacy.id == "n001" && !legacy.has_credentials && !local_credentials(legacy));
    const auto first_name = draft_for("SOCKS5").name;
    for (const auto& draft : fixtures()) verify_node(home, draft, missing && draft.name == first_name);
}

void start_verifier(bool missing) {
    std::wstring exe(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    CHECK(size && size < exe.size());
    exe.resize(size);
    const auto directory = ini::path(ini::File::catalog).parent_path().parent_path().filename();
    auto command = L"\"" + exe + (missing ? L"\" --verify-missing " : L"\" --verify ") + directory.wstring();
    STARTUPINFOW startup{};
    startup.cb = static_cast<DWORD>(sizeof(startup));
    PROCESS_INFORMATION info{};
    CHECK(CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                         nullptr, nullptr, &startup, &info));
    Handle process(info.hProcess, CloseHandle), thread(info.hThread, CloseHandle);
    const auto result = WaitForSingleObject(process.get(), 30000);
    if (result == WAIT_TIMEOUT) {
        TerminateProcess(process.get(), 1);
        WaitForSingleObject(process.get(), 5000);
    }
    CHECK(result == WAIT_OBJECT_0);
    DWORD code = 1;
    CHECK(GetExitCodeProcess(process.get(), &code));
    if (code != 0) std::cerr << "Cold-start verifier exited with code " << code << '\n';
    CHECK(code == 0);
}

void failures(const Home& home) {
    const auto original = snapshot();
    const auto nodes = endpoints();
    const auto reject = [&](const NodeDraft& draft) {
        add_local(home, draft);
        CHECK(!catalog_problem().empty());
        check_public(catalog_problem(), draft);
        CHECK(endpoints() == nodes && snapshot() == original && load_home() == home);
    };
    reject(draft_for("Trojan")); // Duplicate name.
    auto bad = draft_for("VLESS");
    bad.name = "Invalid UUID";
    bad.credential.back() = 'z';
    reject(bad);
    bad = draft_for("HTTP");
    bad.name = "Missing password";
    bad.credential.clear();
    reject(bad);
    bad = draft_for("SOCKS5");
    bad.name = "Missing account";
    bad.username.clear();
    reject(bad);
    bad = draft_for("Hysteria2");
    bad.name = "Missing secret";
    bad.credential.clear();
    reject(bad);
    bad = draft_for("Shadowsocks");
    bad.name = "Bad SS2022 key";
    bad.options.cipher = "2022-blake3-aes-128-gcm";
    reject(bad);
    bad.name = "Unknown cipher";
    for (const auto* cipher : {"", "aes-192-gcm-siv", "unknown"}) {
        bad.options.cipher = cipher;
        CHECK(bad.problem(true) == tr("home.node.needCipher"));
        reject(bad);
    }

    bad = draft_for("Trojan");
    bad.name = "Unexpected username";
    bad.username = "unexpected-account";
    reject(bad);
    bad = draft_for("HTTPS");
    bad.name = "Embedded NUL";
    bad.credential.push_back('\0');
    reject(bad);
    bad.name = "Oversized password";
    bad.credential.assign(1025, 'q');
    reject(bad);

    // Permit reading catalog.ini, but prevent the atomic index replacement
    // after the encrypted file has been staged.
    const auto handle = CreateFileW(ini::path(ini::File::catalog).c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(handle != INVALID_HANDLE_VALUE);
    Handle lock(handle, CloseHandle);
    auto blocked = draft_for("HTTPS");
    blocked.name = "Locked catalog";
    CHECK(blocked.problem(true).empty());
    reject(blocked);
}

void tamper(const Endpoint& first, const Endpoint& second) {
    // Same protocol, server and port. Only the node IDs distinguish these files.
    const auto files = snapshot();
    const auto a = secret_path(first), b = secret_path(second);
    replace_bytes(a, files.at(b));
    replace_bytes(b, files.at(a));
    CHECK(!local_credentials(first) && !local_credentials(second));
    replace_bytes(b, files.at(b));
    auto bytes = files.at(a);
    bytes[bytes.size() / 2] ^= 1;
    replace_bytes(a, bytes);
    CHECK(!local_credentials(first) && local_credentials(second));
    CHECK(fs::remove(a));
    CHECK(!local_credentials(first));
    start_verifier(true);
    replace_bytes(a, files.at(a));
    CHECK(local_credentials(first));
    auto redirected = first;
    redirected.options.server = "other.example.org";
    CHECK(!local_credentials(redirected));
    redirected = first;
    redirected.options.port = "8123";
    CHECK(!local_credentials(redirected));
    redirected = first;
    redirected.protocol = "HTTP";
    CHECK(!local_credentials(redirected));
    redirected = first;
    redirected.subscription_node = true;
    CHECK(!local_credentials(redirected));
    auto ss = by_name("SS 2022 AES");
    CHECK(local_credentials(ss));
    ss.options.cipher = "aes-128-gcm";
    CHECK(!local_credentials(ss));
    CHECK(snapshot() == files);
}

void management(Home home) {
    const auto original = draft_for("SOCKS5");
    const auto prior = by_name(original.name);
    home = select_endpoint(home, prior.id);
    const int index = home.selected;
    CHECK(index >= 0 && endpoints()[index] == prior);
    home = set_favorites(home, {index});
    const auto before = snapshot();
    auto draft = NodeDraft::edit(prior, home.catalog_revision);
    CHECK(draft.keep_auth && draft.username.empty() && draft.credential.empty() && draft.problem(true).empty());
    draft.name = "Second SOCKS5";
    CHECK(edit_local(home, draft) == home && !catalog_problem().empty());
    draft.name = original.name;
    draft.options.server = "another.example.org";
    CHECK(edit_local(home, draft) == home && catalog_problem() == tr("home.node.reenter"));
    CHECK(endpoints()[index] == prior && snapshot() == before);
    draft.options = prior.options;

    // Deny the final INI swap. The staged credentials must be discarded,
    // while the prior version remains readable and selectable.
    const auto handle = CreateFileW(ini::path(ini::File::catalog).c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(handle != INVALID_HANDLE_VALUE);
    Handle lock(handle, CloseHandle);
    draft.code = "HK";
    CHECK(edit_local(home, draft) == home && !catalog_problem().empty());
    CHECK(remove_entry(home, draft) == home && !catalog_problem().empty());
    lock.reset();
    CHECK(snapshot() == before && local_credentials(prior));
    draft.code = original.code;
    home = edit_local(home, draft);
    CHECK(home.saved && catalog_problem().empty() && home == load_home());
    CHECK(!fs::exists(secret_path(prior)) && home.selected == index && home.favorites == std::vector{index});
    CHECK(!endpoints()[index].credential_version.empty());
    verify_node(home, original);
    start_verifier(false); // A second process must find the versioned credentials too.

    CHECK(remove_entry(home, draft) == home && !catalog_problem().empty());
    const auto edited = endpoints()[index];
    draft = NodeDraft::edit(edited, home.catalog_revision);
    draft.name = "Renamed Manual";
    draft.options.server = "another.example.org";
    draft.keep_auth = false;
    draft.username = "replacement-account";
    draft.credential = "replacement-password";
    home = edit_local(home, draft);
    CHECK(home.saved && !fs::exists(secret_path(edited)) && home.selected == index);
    CHECK(endpoints()[index].id == prior.id && home.favorites == std::vector{index});
    verify_node(home, draft);

    const auto replaced = endpoints()[index];
    draft = NodeDraft::edit(replaced, home.catalog_revision);
    draft.keep_auth = false;
    home = edit_local(home, draft);
    CHECK(home.saved && !fs::exists(secret_path(replaced)) && !endpoints()[index].has_credentials);
    verify_node(home, draft);
    draft = NodeDraft::edit(endpoints()[index], home.catalog_revision).with_protocol("VLESS");
    draft.credential = draft_for("VLESS").credential;
    home = edit_local(home, draft);
    CHECK(home.saved && home.selected == index && endpoints()[index].id == prior.id);
    verify_node(home, draft);
    const auto last = endpoints()[index];
    home = remove_entry(home, NodeDraft::edit(last, home.catalog_revision));
    CHECK(catalog_problem().empty() && home.saved && home == load_home());
    CHECK(endpoints()[index].retired && endpoints()[index].options.server.empty() && !local_credentials(last));
    CHECK(home.favorites.empty() && home.selected != index && !fs::exists(secret_path(last)));
    CHECK(!ini::read(ini::File::catalog)->contains(prior.id + ".server"));
}
} // namespace

int main(int argc, char** argv) try {
    if (argc != 1) {
        CHECK(argc == 3);
        const std::string_view mode(argv[1]);
        CHECK(mode == "--verify" || mode == "--verify-missing");
        verify_cold(argv[2], mode == "--verify-missing");
        return 0;
    }
    const auto root = fs::temp_directory_path() / (L"fc-node-auth-" + std::to_wstring(GetCurrentProcessId()) +
                                                   L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path directory;
        ~Cleanup() { std::error_code ignored; fs::remove_all(directory, ignored); }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    CHECK(ini::path(ini::File::catalog) == root / "FuckingClash" / "catalog.ini");
    replace_bytes(root / ".node-test", "offline");
    CHECK(ini::write(ini::File::catalog,
        "[catalog]\nentries=n001\nn001.name=Legacy\nn001.code=JP\nn001.protocol=VLESS\n"));
    auto home = load_home();
    CHECK(home.saved && endpoints().back().id == "n001");
    CHECK(!endpoints().back().has_credentials && !local_credentials(endpoints().back()));
    check_shadowsocks_ciphers();
    check_transport();
    for (const auto& draft : fixtures()) save(home, draft);
    start_verifier(false);
    failures(home);
    tamper(by_name(draft_for("SOCKS5").name), by_name("Second SOCKS5"));
    management(home);
    std::cout << "PASS offline manual node credentials, cold starts, protected storage and rollback\n";
} catch (int line) {
    std::cerr << "Manual node test failed on line " << line << '\n';
    return line;
} catch (...) {
    std::cerr << "Manual node test failed unexpectedly\n";
    return 1;
}
