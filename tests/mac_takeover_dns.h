#pragma once
// Only included by the opt-in macOS acceptance driver.
#include <cstdint>
#include <string>

#if defined(DAFFY_MAC_ACCEPTANCE) && defined(DAFFY_WSM_GUEST)
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <memory>
#include <string_view>
#include <vector>

namespace fc::test {
namespace dns_detail {

inline const std::string& label() {
    static const auto name = "dl-" + std::to_string(arc4random());
    return name;
}

// Do not bind to a device. Check where an ordinary UDP socket would go
// before sending anything, and reject an ambiguous local address.
inline bool uses_tun(int fd, uint64_t index) {
    sockaddr_in source{};
    socklen_t length = sizeof(source);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&source), &length) ||
        source.sin_family != AF_INET || !source.sin_addr.s_addr || !index) return false;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list)) return false;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> release(list, freeifaddrs);
    bool found = false;
    for (auto* it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET ||
            reinterpret_cast<const sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr != source.sin_addr.s_addr) continue;
        if (!(it->ifa_flags & IFF_UP) || !it->ifa_name || !std::string_view(it->ifa_name).starts_with("utun") ||
            if_nametoindex(it->ifa_name) != index) return false;
        found = true;
    }
    return found;
}

inline bool udp_answer(uint64_t index, bool& tun_source) {
    const int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    struct Close { int fd; ~Close() { close(fd); } } guard{fd};
    sockaddr_in remote{};
    remote.sin_len = sizeof(remote);
    remote.sin_family = AF_INET;
    remote.sin_port = htons(53);
    if (inet_pton(AF_INET, "192.0.2.53", &remote.sin_addr) != 1 ||
        connect(fd, reinterpret_cast<sockaddr*>(&remote), sizeof(remote)) || !uses_tun(fd, index)) return false;
    tun_source = true;

    const auto id = arc4random_uniform(65536);
    std::vector<uint8_t> q{uint8_t(id >> 8), uint8_t(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    const auto& first = label();
    q.push_back(uint8_t(first.size()));
    q.insert(q.end(), first.begin(), first.end());
    q.insert(q.end(), {7, 'i','n','v','a','l','i','d', 0, 0,1, 0,1}); // A IN
    if (send(fd, q.data(), q.size(), MSG_DONTWAIT) != ssize_t(q.size())) return false;
    pollfd pending{fd, POLLIN, 0};
    if (poll(&pending, 1, 2000) != 1 || !(pending.revents & POLLIN)) return false;
    std::array<uint8_t, 513> r{};
    const auto n = recv(fd, r.data(), r.size(), MSG_DONTWAIT);
    if (n < ssize_t(q.size() + 16) || n > 512 || r[0] != q[0] || r[1] != q[1] ||
        (r[2] & 0xfa) != 0x80 || (r[3] & 0x0f) != 0 || r[4] || r[5] != 1 || r[6] || r[7] != 1 ||
        !std::equal(q.begin() + 12, q.end(), r.begin() + 12)) return false;
    // Accept the question's name either in full or as a pointer to byte 12.
    auto at = q.size();
    if (r[at] == 0xc0 && r[at + 1] == 12) at += 2;
    else {
        const auto name_size = q.size() - 12 - 4;
        if (size_t(n) < at + name_size + 14 || !std::equal(q.begin() + 12, q.end() - 4, r.begin() + at))
            return false;
        at += name_size;
    }
    return !r[at] && r[at+1] == 1 && !r[at+2] && r[at+3] == 1 &&
           !r[at+8] && r[at+9] == 4 && r[at+10] == 192 && !r[at+11] && r[at+12] == 2 && r[at+13] == 77;
}
} // namespace dns_detail

inline std::string dns_config() {
    return "hosts:\n  \"" + dns_detail::label() + ".invalid\": 192.0.2.77\n";
}

inline bool verify_dns(uint64_t tun_ifindex, bool& os_match) {
    if (!tun_ifindex) return false;
    bool tun_source = false;
    const bool hijacked = dns_detail::udp_answer(tun_ifindex, tun_source);
    // The system resolver can use the excluded management network or
    // special-case .invalid locally. Never infer its path from UDP alone.
    const auto name = dns_detail::label() + ".invalid.";
    auto done = dispatch_semaphore_create(0);
    __block bool resolved = false, matched = false;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        addrinfo hints{}, *answers = nullptr;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(name.c_str(), nullptr, &hints, &answers) == 0) {
            for (auto* it = answers; it; it = it->ai_next) {
                if (it->ai_family != AF_INET || !it->ai_addr || it->ai_addrlen < sizeof(sockaddr_in)) continue;
                resolved = true;
                if (ntohl(reinterpret_cast<const sockaddr_in*>(it->ai_addr)->sin_addr.s_addr) == 0xc000024d)
                    matched = true;
            }
            if (answers) freeaddrinfo(answers);
        }
        dispatch_semaphore_signal(done);
    });
    const bool completed = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC)) == 0;
    os_match = completed && matched;
    std::cout << "dns tunSource=" << tun_source << " udp53=" << hijacked << " osDone=" << completed
              << " osResolved=" << (completed && resolved) << " osMatch=" << (completed && matched) << std::endl;
    return hijacked;
}
} // namespace fc::test
#else
namespace fc::test {
inline std::string dns_config() { return {}; }
inline bool verify_dns(uint64_t, bool&) { return false; }
}
#endif
