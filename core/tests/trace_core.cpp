#include "../src/trace_sample.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc::core;
#define CHECK(value) do { if (!(value)) throw std::runtime_error(#value); } while(false)

std::string document(std::string rows) {
    return R"({"uploadTotal":71,"downloadTotal":89,"connections":)" + rows + "}";
}

void real_shape() {
    const auto body = document(R"([
        {"id":"c400782b-435c-40d8-b721-a257cfb8d817",
         "metadata":{"network":"tcp","type":"HTTPS","sourceIP":"127.0.0.1","sourcePort":"53128",
                     "destinationIP":"192.0.2.5","destinationPort":443,
                     "host":"echo.example","processPath":"C:\\Test\\Private\\daffy-probe.exe",
                     "inboundUser":"user:password"},
         "chains":["SG-ISP","Manual"],"rule":"DomainSuffix","rulePayload":"example",
         "upload":42,"download":73},
        {"id":"other","metadata":{"network":"udp","type":"Tun","sourceIP":"::1",
                     "sourcePort":65535,"destinationIP":"2001:db8::3","destinationPort":"53",
                     "process":"/Applications/Example.app/Contents/MacOS/Example"},
         "chains":["DIRECT"],"rule":"IPCIDR","rulePayload":"2001:db8::/32"}
    ])");
    TraceFrame frame;
    auto metrics = trace_detail::sample(body, frame);
    CHECK(metrics && metrics->upload_total == 71 && metrics->download_total == 89 && metrics->connections == 2);
    CHECK(frame.valid && !frame.truncated && frame.rows.size() == 2);
    const auto& a = frame.rows[0];
    CHECK(a.host == "echo.example" && a.id == "c400782b-435c-40d8-b721-a257cfb8d817");
    CHECK(a.process == "daffy-probe.exe" && a.network == "tcp" && a.inbound == "HTTPS");
    CHECK(a.source_ip == "127.0.0.1" && a.source_port == 53128 && a.destination_port == 443);
    CHECK(a.rule == "DomainSuffix" && a.payload == "example" && a.chains.size() == 2);
    CHECK(a.chains[0] == "SG-ISP" && a.chains[1] == "Manual" && a.upload == 42 && a.download == 73);
    const auto& b = frame.rows[1];
    CHECK(b.host == "2001:db8::3" && b.source_port == 65535 && b.destination_port == 53);
    CHECK(b.process == "Example" && b.payload == "2001:db8::/32" && b.inbound == "Tun");
    CHECK(trace_detail::sample(document("null"), frame));
    CHECK(frame.valid && !frame.truncated && frame.rows.empty());
    CHECK(!trace_detail::sample("{}", frame) && !frame.valid && frame.rows.empty());
    CHECK(!trace_detail::sample(document("[false]"), frame) && !frame.valid);
}

void private_fields() {
    TraceFrame frame;
    const auto doc = document(R"([
        {"id":"a","metadata":{"host":"https://example.test/secret","destinationIP":"192.0.2.8",
                   "sourcePort":"65536","destinationPort":"443x","sourceIP":"abc@example.invalid",
                   "process":"https://example.test/private","type":"Basic xyz","network":"abc\n"},
         "rule":"Authorization","rulePayload":"secret=x","chains":["good","token: xyz"]},
        {"id":"b","metadata":{"sourcePort":-2,"destinationPort":65537,"processPath":"/private/program"},
         "rulePayload":"/private/app/file","chains":["x","https://example.test/sub/secret"]},
        {"id":"c","metadata":{"sourcePort":"42","sourcePort":33}},
        {"id":"a","metadata":{}},
        {"id":"bad?url","metadata":{}}
    ])");
    const auto totals = trace_detail::sample(doc, frame);
    CHECK(totals && totals->connections == 5 && frame.valid && frame.truncated && frame.rows.size() == 2);
    const auto& first = frame.rows[0];
    CHECK(first.host.empty() && first.source_ip.empty() && first.process.empty() && first.chains.empty());
    CHECK(first.network.empty() && first.inbound.empty() && first.rule.empty() && first.payload.empty());
    CHECK(!first.source_port && !first.destination_port);
    CHECK(frame.rows[1].process == "program" && frame.rows[1].payload.empty() && frame.rows[1].chains.empty());
    CHECK(!frame.rows[1].source_port && !frame.rows[1].destination_port);
    const auto long_host = document(R"([{"id":"x","metadata":{"host":")" + std::string(300, 'x') + R"("}}])");
    CHECK(trace_detail::sample(long_host, frame) && frame.rows.size() == 1 && frame.rows[0].host.empty());
}

void bounded_rows() {
    std::string rows = "[";
    for (std::size_t i = 0; i <= trace_detail::max_rows; ++i) {
        if (i) rows += ',';
        rows += R"({"id":")" + std::to_string(i) + R"(","metadata":{}})";
    }
    rows += ']';
    TraceFrame frame;
    const auto totals = trace_detail::sample(document(rows), frame);
    CHECK(totals && totals->connections == trace_detail::max_rows + 1);
    CHECK(frame.valid && frame.truncated && frame.rows.size() == trace_detail::max_rows);
    CHECK(trace_detail::sample(document("[]"), frame) && !frame.truncated && frame.rows.empty());
}
} // namespace

int main() try {
    real_shape();
    private_fields();
    bounded_rows();
    std::cout << "PASS offline connection metadata, redaction, bounds and counters\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << "Connection trace test failed: " << error.what() << '\n';
    return 1;
}
