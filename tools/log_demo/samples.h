#pragma once

#include "logbook.h"

namespace fc::demo {

// Serial keeps the stream moving across both a clear and the 500-row rollover.
inline void append(Logbook& book) {
    using enum LogLevel;
    static constexpr std::array hosts{
        "video.example", "sync.example", "chat.example", "store.example",
        "images.example", "api.example", "music.example", "docs.example", "cdn.example"};
    static constexpr std::array routes{
        "日本 · 东京 01", "新加坡 01", "中国 · 香港 01", "韩国 · 首尔 01", "美国 · 洛杉矶 01"};
    const auto n = book.serial;
    const auto host = hosts[n % hosts.size()];
    const auto route = routes[(n / 3) % routes.size()];
    const auto delay = 18 + (n * 37) % 83;
    switch (n % 32) {
        case 0: case 7: case 19: case 26:
            book.add(debug, "代理", std::format("DNS 缓存命中 · {} · 剩余 {} 秒", host, 12 + n % 240));
            break;
        case 3: case 14: case 22: case 30:
            book.add(info, "应用", std::format("活跃连接 {} 条 · 上传 {} KB/s · 下载 {} MB/s",
                                             8 + n % 41, 56 + n * 19 % 900, 1 + n * 7 % 19));
            break;
        case 5: case 16: case 29:
            book.add(debug, "配置", std::format("{} 命中规则「默认代理」 · {}", host, route));
            break;
        case 8:
            book.add(warning, "连通性", std::format("{} 延迟升至 {} ms，准备复测", route, delay + 240));
            break;
        case 9:
            book.add(info, "连通性", std::format("{} 复测完成 · {} ms", routes[((n - 1) / 3) % routes.size()], delay));
            break;
        case 11:
            book.add(debug, "订阅", "节点列表校验完成 · 17 个节点");
            break;
        case 18:
            book.add(error, "连通性", std::format("{} 连接超时 · 已等待 3 秒", host));
            break;
        case 23:
            book.add(debug, "设置", "已读取代理偏好 · 规则模式");
            break;
        case 1: case 6: case 12: case 21: case 27:
            book.add(info, "连通性", std::format("{} · {} ms · {}", host, delay, route));
            break;
        default:
            book.add(info, "代理", std::format("{} · {}:443 → {}", n % 3 ? "TCP" : "UDP", host, route));
    }
}

inline Logbook initial() {
    Logbook book;
    book.add(LogLevel::info, "应用", "离线演示已启动，所有记录均为模拟数据");
    while (book.rows.size() < 14) append(book);
    return book;
}

} // namespace fc::demo
