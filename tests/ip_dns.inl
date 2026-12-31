// Included by ip_session.cpp. All provider replies come from local fixtures.
void dns_diagnostics() {
    const auto sample = [](std::string body) {
        auto result = probe::measure({}, [&](const probe::Target& t) {
            if (t.host == "bash.ws" && t.path.starts_with("/dnsleak/"))
                return probe::Response{200, 17, body};
            return fixture(t);
        }, {});
        CHECK(result.success);
        return result.reading;
    };
    const auto policy = probe::parse_dns_policy(
        " 1.1.1.1\r\n\n 2606:4700:4700:0:0:0:0:1111 \n1.1.1.1\n2606:4700:4700::1111\n");
    CHECK(policy && policy->addresses.size() == 2);
    CHECK(probe::parse_dns_policy(policy->lines()) == policy);
    CHECK(probe::parse_dns_policy(" \r\n ")->addresses.empty());
    for (auto bad : {"1.1.1.1/32", "localhost", "10.0.0.8", "1.1.1.1:53", "https://dns.example",
                     "1.1.1.1\nbad", "1.1.1.1,8.8.8.8", "::1"})
        CHECK(!probe::parse_dns_policy(bad));
    std::string many;
    for (int i = 1; i <= 24; ++i) many += "8.8.8." + std::to_string(i) + "\n";
    CHECK(probe::parse_dns_policy(many));
    CHECK(!probe::parse_dns_policy(many + "8.8.8.25"));

    // DNS test egress differs from the main ChatGPT sample. Only compare
    // with the same test's egress, even if a provider supplies a conclusion.
    auto r = sample(R"([{"type":"ip","ip":"8.8.8.8","country_code":"us"},
        {"type":"dns","ip":"1.1.1.10","country_code":"US"},
        {"type":"dns","ip":"2606:4700:4700::1111","country_code":"us"},
        {"type":"dns","ip":"2606:4700:4700::1111","country_code":"us"},
        {"type":"conclusion","ip":"no leak"}])");
    CHECK(r.region_status() == "ip.aligned" && r.dns_status() == "ip.dns_unset");
    r.policy = *policy;
    CHECK(r.dns_hits() == 1 && r.dns.resolvers.size() == 2 && r.dns_status() == "ip.dns_hit");
    auto mismatch = sample(R"([{"type":"ip","ip":"9.9.9.9"},
        {"type":"dns","ip":"1.1.1.10","country_code":"US"},
        {"type":"conclusion","ip":"1.1.1.1"}])");
    mismatch.policy = *policy;
    CHECK(mismatch.region_status() == "ip.mismatch" && mismatch.dns_status() == "ip.dns_miss");
    auto missing = sample(R"([{"type":"ip","ip":"8.8.8.8"},{"type":"dns","ip":"1.1.1.1","country_code":"US"}])");
    missing.policy = *policy;
    CHECK(missing.region_status() == "ip.dns_unknown" && missing.dns_hits() == 1);
    for (auto body : {"[]", "invalid", R"([{"type":"dns","ip":"10.0.0.8"}])",
         R"([{"type":"dns","ip":"1.1.1.1"},{"type":"error"}])",
         R"([{"type":"dns","ip":"8.8.4.4"},{"type":"dns","ip":"bad"}])"}) {
        auto reading = sample(body);
        reading.policy = *policy;
        CHECK(reading.dns_status() == "ip.dns_unknown" && !reading.dns_hits() && !reading.dns_checked());
    }

    IpSession session;
    Home home;
    home.system_proxy = true;
    probe::Ticket task;
    TitleNotice notice;
    TitleFeedback feedback;
    feedback.listen([&](TitleNotice n){ notice = std::move(n); });
    session.sync(home, SpeedRoute{42,17891,1,1}, [&](const auto&) {
        return task = std::make_shared<probe::Mailbox>();
    });
    task->result = probe::measure({}, fixture, {});
    session.set_dns_policy(*policy);
    CHECK(session.poll(feedback, 100) && session.outlet->dns_hits() == 1);
    CHECK(notice.key == "ip.dns_alert" && notice.level == NoticeLevel::error);
    session.set_dns_policy({});
    CHECK(session.outlet->dns_status() == "ip.dns_unset" && session.checked_at() == 100 && !session.busy());

    CHECK(probe::load_dns_policy() == probe::DnsPolicy{});
    CHECK(probe::save_sources("example_test_key", *policy));
    auto fields = ini::read(ini::File::ip);
    CHECK(fields && fields->at("dns").find("1.1.1.1") == std::string::npos);
    CHECK(probe::load_dns_policy() == policy && probe::has_key());
    CHECK(!probe::save_sources("bad key", {}) && probe::load_dns_policy() == policy);
    CHECK(probe::save_sources("", {}) && probe::has_key() && probe::load_dns_policy().addresses.empty());
    CHECK(ini::read(ini::File::ip)->at("key") == fields->at("key"));
    CHECK(probe::save_sources("", *policy) && probe::save_key("") && !probe::has_key());
    CHECK(probe::load_dns_policy() == policy);
    CHECK(ini::write(ini::File::ip, "[ip]\nversion=1\ndns=invalid\n"));
    r.policy = probe::load_dns_policy();
    CHECK(r.policy.unreadable && !r.dns_hits() && r.dns_explanation() == "ip.dns_read_error");
    CHECK(probe::save_sources("", {}));
}
