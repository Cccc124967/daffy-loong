#include "catalog_seed.h"

// Fixed graph vertices for deterministic relay/gesture and IP scenarios.
// The desktop and migration tests use src/catalog_seed.cpp instead.
namespace fc::detail {
CatalogSeed initial_catalog() {
    CatalogSeed seed;
    seed.sources.push_back({"Fixture B", {}, "fixture-b"});
    seed.sources.push_back({"Fixture A", {}, "fixture-a"});
    seed.nodes = {
        {"jp-tokyo-01", "日本 · 东京 01", "JP", "VLESS", 32, 2},
        {"hk-01", "中国 · 香港 01", "HK", "Trojan", 19, 2},
        {"sg-01", "新加坡 01", "SG", "Hysteria2", 56, 2},
        {"us-la-01", "美国 · 洛杉矶 01", "US", "VLESS", 143, 1},
        {"kr-seoul-01", "韩国 · 首尔 01", "KR", "Shadowsocks", 45, 1},
        {"tw-taipei-01", "中国 · 台北 01", "TW", "Trojan", 28, 1},
        {"de-fra-01", "德国 · 法兰克福 01", "DE", "Shadowsocks", 184, 2},
        {"gb-lon-01", "英国 · 伦敦 01", "GB", "Trojan", 195, 2},
        {"au-syd-01", "澳大利亚 · 悉尼 01", "AU", "VLESS", 126, 2},
        {"fr-par-01", "法国 · 巴黎 01", "FR", "Hysteria2", 189, 2},
        {"ca-van-01", "加拿大 · 温哥华 01", "CA", "Shadowsocks", 118, 2},
        {"nl-ams-01", "荷兰 · 阿姆斯特丹 01", "NL", "VLESS", 171, 2},
        {"jp-osaka-01", "日本 · 大阪 01", "JP", "Trojan", 38, 1},
        {"my-kul-01", "马来西亚 · 吉隆坡 01", "MY", "Hysteria2", 72, 1},
        {"th-bkk-01", "泰国 · 曼谷 01", "TH", "Shadowsocks", 68, 1},
        {"nz-akl-01", "新西兰 · 奥克兰 01", "NZ", "Trojan", 147, 1},
        {"in-bom-01", "印度 · 孟买 01", "IN", "VLESS", 99, 1},
    };
    return seed;
}
} // namespace fc::detail
