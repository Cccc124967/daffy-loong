#include <fc/core_conflicts.h>

#include <algorithm>
#include <array>
#include <utility>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace fc::core::conflict {
namespace {
using View = std::wstring_view;
using Address = std::array<std::uint8_t, 16>;

View trim(View value) noexcept {
    const auto start = value.find_first_not_of(L" \t");
    if (start == value.npos) return {};
    return value.substr(start, value.find_last_not_of(L" \t") - start + 1);
}

wchar_t lower(wchar_t c) noexcept {
    return c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

bool matches(View input, View lowercase) noexcept {
    return std::ranges::equal(input, lowercase, [](wchar_t a, wchar_t b) { return lower(a) == b; });
}

bool digit(wchar_t c) noexcept { return c >= L'0' && c <= L'9'; }

// Windows also accepts short, octal and hexadecimal IPv4 literals in some
// contexts. Never report those as ordinary remote DNS names.
bool hostname(View host) noexcept {
    if (host.ends_with(L'.')) host.remove_suffix(1);
    if (host.empty() || host.size() > 253) return false;
    for (;;) {
        const auto dot = host.find(L'.');
        const auto label = host.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == L'-' || label.back() == L'-')
            return false;
        for (const auto c : label)
            if (!digit(c) && c != L'-' && !(lower(c) >= L'a' && lower(c) <= L'z')) return false;
        if (dot == host.npos) {
            if (matches(label.substr(0, 2), L"0x"))
                return !std::ranges::all_of(label.substr(2), [](wchar_t c) {
                    return digit(c) || (lower(c) >= L'a' && lower(c) <= L'f');
                });
            return !std::ranges::all_of(label, digit);
        }
        host.remove_prefix(dot + 1);
    }
}

bool decimal_quad(View value) noexcept {
    for (unsigned i = 0; i < 4; ++i) {
        const auto dot = value.find(L'.');
        if ((dot == value.npos) != (i == 3)) return false;
        const auto octet = value.substr(0, dot);
        if (octet.empty() || octet.size() > 3 || (octet.size() > 1 && octet.front() == L'0') ||
            !std::ranges::all_of(octet, digit)) return false;
        if (dot != value.npos) value.remove_prefix(dot + 1);
    }
    return true;
}

// inet_pton only converts numeric literals. No resolver, socket or PAC code.
bool numeric(View host, int family, Address& address) noexcept {
    std::array<char, 46> text{};
    if (host.empty() || host.size() >= text.size()) return false;
    const auto colon = host.rfind(L':');
    if (family == AF_INET) {
        if (!decimal_quad(host)) return false;
    } else if (colon == host.npos ||
               (host.find(L'.') != host.npos && !decimal_quad(host.substr(colon + 1)))) return false;
    for (std::size_t i = 0; i < host.size(); ++i) {
        const auto c = host[i];
        if (!digit(c) && c != L'.' && c != L':' && !(lower(c) >= L'a' && lower(c) <= L'f'))
            return false;
        text[i] = static_cast<char>(c);
    }
    return inet_pton(family, text.data(), address.data()) == 1;
}

bool classify(View host, bool v6, std::string& local) {
    Address ip{};
    if (!v6) {
        if (matches(host, L"localhost") || matches(host, L"localhost.")) {
            local = "localhost";
            return true;
        }
        if (!numeric(host, AF_INET, ip)) return hostname(host);
    } else {
        if (!numeric(host, AF_INET6, ip)) return false;
        if (std::all_of(ip.begin(), ip.begin() + 15, [](auto b) { return b == 0; })) {
            if (!ip[15]) return false;
            if (ip[15] == 1) local = "::1";
            return true;
        }
        const bool mapped = ip[10] == 255 && ip[11] == 255 &&
            std::all_of(ip.begin(), ip.begin() + 10, [](auto b) { return b == 0; });
        if (!mapped) return ip[0] != 255;
        std::copy_n(ip.begin() + 12, 4, ip.begin());
    }
    if (ip[0] == 127)
        local = "127." + std::to_string(ip[1]) + "." + std::to_string(ip[2]) + "." + std::to_string(ip[3]);
    return ip[0] != 0 && ip[0] < 224;
}

bool endpoint(View value, Proxy& result) {
    const auto scheme = value.find(L"://");
    if (scheme != value.npos) {
        const auto prefix = value.substr(0, scheme);
        if (!matches(prefix, L"http") && !matches(prefix, L"https") && !matches(prefix, L"socks") &&
            !matches(prefix, L"socks4") && !matches(prefix, L"socks5")) return false;
        value.remove_prefix(scheme + 3);
    }
    const auto colon = value.rfind(L':');
    if (colon == value.npos) return false;
    auto host = value.substr(0, colon);
    const auto number = value.substr(colon + 1);
    if (number.empty() || number.size() > 5 || number.front() == L'0') return false;
    unsigned port = 0;
    for (const auto c : number) {
        if (!digit(c)) return false;
        port = port * 10 + static_cast<unsigned>(c - L'0');
    }
    if (port > 65535) return false;
    const bool v6 = host.starts_with(L'[') && host.ends_with(L']');
    if (v6) host = host.substr(1, host.size() - 2);
    std::string local;
    if (!classify(host, v6, local)) return false;
    if (local.empty()) result.remote = true;
    else {
        Endpoint item{std::move(local), static_cast<std::uint16_t>(port)};
        if (std::ranges::find(result.local, item) == result.local.end())
            result.local.push_back(std::move(item));
    }
    return true;
}

bool parse_manual(View input, Proxy& result) {
    if (input.size() > 4096 || input.find(L'@') != input.npos) return false;
    input = trim(input);
    if (input.find(L'=') == input.npos) return endpoint(input, result);
    // One assignment per protocol. Different protocols may share a listener.
    constexpr std::array<View, 4> protocols{L"http", L"https", L"ftp", L"socks"};
    std::array<bool, protocols.size()> seen{};
    while (!input.empty()) {
        const auto equal = input.find(L'=');
        if (equal == input.npos) return false;
        const auto key = trim(input.substr(0, equal));
        const auto it = std::ranges::find_if(protocols, [key](View item) { return matches(key, item); });
        if (it == protocols.end()) return false;
        auto& used = seen[static_cast<std::size_t>(it - protocols.begin())];
        if (used) return false;
        used = true;
        input = trim(input.substr(equal + 1));
        const auto end = input.find_first_of(L"; \t");
        if (!endpoint(input.substr(0, end), result)) return false;
        if (end == input.npos) break;
        input = trim(input.substr(end));
        if (input.starts_with(L';')) input = trim(input.substr(1));
    }
    return true;
}
} // namespace

Proxy parse_proxy(std::wstring_view manual, bool pac, bool autodetect) {
    Proxy result;
    result.pac = pac;
    result.autodetect = autodetect;
    result.manual = !manual.empty();
    if (result.manual && !parse_manual(manual, result)) {
        // Never classify a partial configuration as our own proxy.
        result.malformed = true;
        result.remote = false;
        result.local.clear();
    }
    return result;
}

} // namespace fc::core::conflict
