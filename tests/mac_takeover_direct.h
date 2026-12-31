#pragma once
#include "desktop_core.h"
#include "diagnostics.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

namespace fc::test {

// Keep both endpoints on the guest's loopback interface. A successful echo
// alone doesn't prove which rule was used, so hold it open for the sampler.
inline bool verify_direct() {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    struct Socket {
        int fd;
        ~Socket() { if (fd >= 0) ::close(fd); }
        bool prepare() const {
            const int on = 1;
            return fd >= 0 && !fcntl(fd, F_SETFL, O_NONBLOCK) &&
                   !setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
        }
        int port() const {
            sockaddr_in a{};
            socklen_t n = sizeof(a);
            if (getsockname(fd, reinterpret_cast<sockaddr*>(&a), &n) ||
                a.sin_family != AF_INET || a.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return 0;
            return ntohs(a.sin_port);
        }
    };

    bool echo = false, unique = false, cidr = false, direct = false;
    auto run = [&] {
        const auto route = desktop_core().speed_route();
        if (!route || route->port != 17891 || !owns_speed_listener(*route)) return false;
        const auto deadline = Clock::now() + 3500ms;
        auto wait = [&](int fd, short events) {
            pollfd p{fd, events, 0};
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
            return left > 0ms && ::poll(&p, 1, int(left.count())) == 1 && (p.revents & events);
        };
        auto transfer = [&](int fd, bool write, char* data, size_t length) {
            while (length) {
                if (!wait(fd, write ? POLLOUT : POLLIN)) return false;
                const auto n = write ? ::send(fd, data, length, 0) : ::recv(fd, data, length, 0);
                if (n <= 0) return false;
                data += n;
                length -= size_t(n);
            }
            return true;
        };
        Socket listener{::socket(AF_INET, SOCK_STREAM, 0)}, client{::socket(AF_INET, SOCK_STREAM, 0)};
        sockaddr_in a{};
        a.sin_len = sizeof(a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (!listener.prepare() || !client.prepare() ||
            ::bind(listener.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) || ::listen(listener.fd, 1)) return false;
        const int target = listener.port();
        if (!target) return false;
        diag::poll(2);
        a.sin_port = htons(route->port);
        if (::connect(client.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) && errno != EINPROGRESS) return false;
        int error = 0;
        socklen_t n = sizeof(error);
        if (!wait(client.fd, POLLOUT) || getsockopt(client.fd, SOL_SOCKET, SO_ERROR, &error, &n) || error) return false;
        const int source = client.port();
        auto endpoint = "127.0.0.1:" + std::to_string(target);
        auto request = "CONNECT " + endpoint + " HTTP/1.1\r\nHost: " + endpoint + "\r\n\r\n";
        if (!source || !transfer(client.fd, true, request.data(), request.size())) return false;
        std::string head;
        while (!head.ends_with("\r\n\r\n")) {
            char c;
            if (head.size() >= 1024 || !transfer(client.fd, false, &c, 1)) return false;
            head += c;
        }
        if (!head.starts_with("HTTP/1.1 200 ") && !head.starts_with("HTTP/1.0 200 ")) return false;
        std::array<char, 16> nonce{}, buffer{};
        arc4random_buf(nonce.data(), nonce.size());
        if (!transfer(client.fd, true, nonce.data(), nonce.size()) || !wait(listener.fd, POLLIN)) return false;
        Socket server{::accept(listener.fd, nullptr, nullptr)};
        if (!server.prepare() || !transfer(server.fd, false, buffer.data(), buffer.size()) || buffer != nonce ||
            !transfer(server.fd, true, buffer.data(), buffer.size()) ||
            !transfer(client.fd, false, buffer.data(), buffer.size()) || buffer != nonce) return false;
        echo = true;
        while (Clock::now() < deadline) {
            const auto frame = diag::poll(2);
            if (desktop_core().speed_route() != route) return false;
            if (frame.valid && !frame.truncated) {
                int count = 0;
                for (const auto& row : frame.rows) {
                    if (row.source_port != source || row.destination_port != target ||
                        row.host != "127.0.0.1" || row.network != "tcp" || row.id.empty()) continue;
                    ++count;
                    cidr = row.rule == "IPCIDR · 127.0.0.0/8" || row.rule == "IP-CIDR · 127.0.0.0/8";
                    direct = row.outbound == "DIRECT";
                }
                if (count > 1) return false;
                unique = count == 1;
                if (unique && cidr && direct) return true;
            }
            std::this_thread::sleep_for(45ms);
        }
        return false;
    };
    const bool ok = run();
    std::cout << "direct echo=" << echo << " unique=" << unique << " cidr=" << cidr
              << " outbound=" << direct << " ok=" << ok << std::endl;
    return ok;
}
} // namespace fc::test
