#include "proxy_measure_detail.h"
#include <iostream>

#define CHECK(...) do { if (!(__VA_ARGS__)) { std::cerr << "failed at " << __LINE__ << '\n'; return 1; } } while (0)

int main() {
    using namespace fc;
    using namespace fc::measurement;
    std::vector<Request> requests{{{"edge", "mid", "exit"}, {}}, {{"exit"}, {}}};
    const Plan plan(requests);
    CHECK(plan.hops.size() == 4 && plan.exits.size() == 2);
    CHECK(plan.hops[0].dialer.empty() && plan.hops[1].dialer == plan.hops[0].name);
    CHECK(plan.hops[2].dialer == plan.hops[1].name && plan.hops[3].dialer.empty());
    CHECK(plan.exits[0] == plan.hops[2].name && plan.exits[1] == plan.hops[3].name);
    CHECK(plan.exits[0] != plan.exits[1]);
    CHECK(core::http::valid_path(plan.url(0, 2750)));
    CHECK(plan.url(0, 2750).starts_with("/proxies/" + plan.hops[2].name + "/delay?url=https%3A"));
    CHECK(plan.url(1, 2750).ends_with("&timeout=2750&expected=204"));
    const auto fake = [](const std::vector<RouteHop>& hops) {
        std::vector<std::string> entries;
        for (const auto& hop : hops)
            entries.push_back("{name: " + hop.name + ", type: hysteria2, server: example.invalid, port: 443" +
                (hop.dialer.empty() ? "" : ", dialer-proxy: " + hop.dialer) + "}");
        return entries;
    };
    const std::string token(64, 'a');
    const auto yaml = plan.payload(fake, 19055, token);
    CHECK(yaml.find("mixed-port:") == yaml.npos && yaml.find("tun:") == yaml.npos);
    CHECK(yaml.find("external-controller: 127.0.0.1:19055\n") != yaml.npos);
    CHECK(yaml.find("dialer-proxy: " + plan.hops[1].name) != yaml.npos);
    CHECK(yaml.find("MATCH,REJECT") != yaml.npos && yaml.find("allow-lan: false") != yaml.npos);
    CHECK(plan.payload(fake, 0, token).empty());
    CHECK(plan.payload(fake, 19055, "invalid").empty());
    CHECK(plan.payload([](const auto&){ return std::nullopt; }, 19055, token).empty());
    CHECK(plan.payload([](const auto&){ return std::vector<std::string>(4, "{}\ntun: {enable: true}"); },
                       19055, token).empty());
    CHECK(outcome({{}, R"({"delay":37})"}, 500, false) == SpeedResult{SpeedStatus::ok, 37});
    CHECK(outcome({{}, R"({"delay":0})"}, 500, false).status == SpeedStatus::failed);
    CHECK(outcome({{}, R"({"delay":12,"delay":18})"}, 500, false).status == SpeedStatus::failed);
    CHECK(outcome({{}, R"({"delay":501})"}, 500, false).status == SpeedStatus::timeout);
    CHECK(outcome({{core::Error::controller_http, 504}}, 500, false).status == SpeedStatus::timeout);
    CHECK(outcome({{core::Error::controller_http, 503}}, 500, false).status == SpeedStatus::failed);
    CHECK(outcome({{core::Error::controller_unavailable}}, 500, true).status == SpeedStatus::timeout);

    Samples samples;
    samples["failed"].result = {SpeedStatus::failed, 1};
    samples["timeout"].result = {SpeedStatus::timeout, 2};
    CHECK(fastest(samples).empty());
    samples["single"].result = {SpeedStatus::ok, 80};
    samples["multi"].result = {SpeedStatus::pending};
    CHECK(fastest(samples).empty());
    samples["multi"].result = {SpeedStatus::ok, 45};
    CHECK(fastest(samples) == "multi");
    auto box = std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    requests[0].ticket = box;
    requests[0].finish({SpeedStatus::ok, 22});
    requests[0].finish({SpeedStatus::failed});
    CHECK(box->load() == SpeedResult{SpeedStatus::ok, 22});
    box.reset();
    CHECK(requests[0].ticket.expired());
    requests[0].finish({SpeedStatus::ok, 1});
}
