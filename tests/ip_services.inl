// Included by ip_session.cpp. No transport is linked into this target.
void service_diagnostics() {
    struct Sample {
        int status;
        bool reached;
        std::string_view key;
    };
    constexpr Sample samples[]{
        {0, false, "ip.failed"}, {101, false, "ip.failed"}, {600, false, "ip.failed"},
        {200, true, "ip.ai_reply"}, {204, true, "ip.ai_reply"}, {302, true, "ip.ai_redirect"},
        {400, true, "ip.ai_request_error"}, {401, true, "ip.ai_auth"},
        {403, true, "ip.ai_restricted"}, {407, false, "ip.ai_proxy_auth"},
        {408, true, "ip.ai_request_timeout"}, {429, true, "ip.ai_rate"},
        {451, true, "ip.ai_restricted"}, {500, false, "ip.ai_server_error"},
        {502, false, "ip.ai_gateway"}, {503, false, "ip.ai_unavailable"},
        {504, false, "ip.ai_gateway"}
    };
    for (const auto& sample : samples) {
        const probe::Service service{31, sample.status};
        CHECK(service.reached() == sample.reached && service.outcome_key() == sample.key);
        CHECK(service.success() == (sample.status >= 200 && sample.status < 300));
        const auto code = sample.status >= 200 && sample.status < 600;
        CHECK(service.label() == (code ? "HTTP " + std::to_string(sample.status) : "—"));
        for (auto lang : {Language::zh, Language::en})
            CHECK(!tr(lang, sample.key).empty() && tr(lang, sample.key) != sample.key);
    }

    auto retest = [](probe::Response site, probe::Response api) {
        std::atomic<int> web_calls{}, api_calls{};
        auto result = probe::measure({probe::Mode::connectivity}, [&](const probe::Target& t) {
            if (t.headers_only && t.host == "chatgpt.com" && t.path == "/") {
                ++web_calls;
                return site;
            }
            if (t.headers_only && t.host == "api.openai.com" && t.path == "/v1/models") {
                ++api_calls;
                return api;
            }
            return probe::Response{};
        }, {});
        CHECK(result.success && web_calls == 1 && api_calls == 1);
        return result;
    };
    auto normal = retest({200, 19}, {401, 63});
    CHECK(normal.issue.empty() && normal.reading.connected() && normal.reading.expected_responses());
    CHECK(!normal.reading.services[1].success() && normal.reading.services[1].ms == 63);
    auto restricted = retest({403, 29}, {429, 14});
    CHECK(restricted.issue == "ip.partial" && restricted.reading.reached_count() == 2);
    for (int score : {-1, 0, 100}) {
        restricted.reading.score = score;
        CHECK(!restricted.reading.expected_responses() && restricted.reading.connected());
    }
    const auto gateway = retest({502, 33}, {401, 25});
    CHECK(gateway.reading.reached_count() == 1 && gateway.issue == "ip.partial");
    CHECK(gateway.reading.services[0].ms == 33 && gateway.reading.services[0].label() == "HTTP 502");
    const auto failed = retest({0, 1000, {}, true}, {});
    CHECK(failed.issue == "ip.partial" && failed.reading.reached_count() == 0);
    CHECK(failed.reading.services[0].outcome_key() == "ip.ai_timeout" && !failed.reading.services[0].ms);
    CHECK(failed.reading.services[1].outcome_key() == "ip.failed");
}
