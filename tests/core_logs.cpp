#include "core_log_view.h"
#include "log_stream.h"

#include <format>
#include <iostream>
#include <stdexcept>

namespace {
using namespace fc;
using namespace fc::core;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "core_logs.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

constexpr std::string_view sample = R"({"type":"info","payload":"[TCP] 127.0.0.1:1250 --> example.test:443 using 东京"})" "\n";

void framing() {
    LogInbox inbox;
    logs::Decoder decode(inbox);
    const Platform::LogSink sink = [&](std::string_view bytes) { decode.feed(bytes); };
    CHECK(!http::valid_path(Platform::log_path)); // Only the owned stream operation may select it.
    http::Reply chunked(Platform::log_path, &sink);
    auto chunk = [](std::string_view line) { return std::format("{:x}\r\n{}\r\n", line.size(), line); };
    const auto wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
        chunk(sample.substr(0, 17)) + chunk(sample.substr(17)) + chunk(sample);
    for (char byte : wire) chunked.feed(std::string_view(&byte, 1));
    CHECK(!chunked.done() && inbox.take().size() == 2);
    // More than one ordinary reply's total metadata and body budget.
    const auto piece = chunk(sample);
    for (int i = 0; i < 12000; ++i) chunked.feed(piece);
    CHECK(!chunked.done() && inbox.take().size() == LogInbox::capacity);
    chunked.feed("0\r\n\r\n");
    CHECK(chunked.done() && std::move(chunked).take().ok());
    http::Reply open(Platform::log_path, &sink);
    open.feed("HTTP/1.0 200 OK\r\n\r\n");
    open.feed(sample);
    CHECK(inbox.take().size() == 1 && !open.done());
    CHECK(std::move(open).take().ok());
    for (auto bad : {"401 Unauthorized", "403 Forbidden", "302 Redirect", "204 No Content", "206 Partial"}) {
        http::Reply refused(Platform::log_path, &sink);
        refused.feed(std::string("HTTP/1.1 ") + bad + "\r\n\r\n" + std::string(sample));
        CHECK(refused.done() && !std::move(refused).take().ok() && inbox.take().empty());
    }
}

void filters() {
    LogInbox inbox;
    logs::Decoder decode(inbox);
    decode.feed("bad json\n{}\n{\"type\":\"warn\",\"payload\":1}\n");
    decode.feed(R"({"type":"info","payload":"ambiguous","payload":"duplicate"})" "\n");
    decode.feed(R"({"type":"unknown","payload":"bad"})" "\n");
    decode.feed(std::string(20000, 'x'));
    decode.feed(sample); // Still part of the oversized line.
    CHECK(inbox.take().empty());
    for (char byte : sample) decode.feed(std::string_view(&byte, 1));
    decode.feed(R"({"type":"warning","payload":"timeout Example.test"})" "\r\n"
                R"({"type":"error","payload":"DNS lookup failed"})" "\n"
                R"({"type":"debug","payload":"cache hit"})" "\n");
    Logbook book;
    book.add(LogLevel::info, "应用", "client");
    CHECK(append_core_logs(book, inbox.take()));
    CHECK(!append_core_logs(book, inbox.take()));
    CHECK(book.rows.size() == 5 && book.rows.front().code() == std::string("DEBUG"));
    CHECK(source_label(Language::zh, "内核") == "内核" && source_label(Language::en, "内核") == "Core");
    CHECK(book.filter({0, "内核"}).size() == 4);
    CHECK(book.filter({1, "内核", "东京"}).size() == 1);
    CHECK(book.filter({2, "内核", "example.TEST"}).size() == 1);
    CHECK(book.filter({3, "内核", "dns"}).size() == 1);
    CHECK(book.filter({4, "内核", "cache"}).size() == 1);
    CHECK(book.filter({0, "应用"}).size() == 1);
    decode.feed(sample);
    inbox.clear();
    CHECK(!append_core_logs(book, inbox.take()));
}

void credentials() {
    LogInbox inbox;
    logs::Decoder decode(inbox);
    for (auto text : {"https://provider.invalid/SENSITIVE", "bob:SENSITIVE@example.test",
                      "Bearer SENSITIVE", "Basic SENSITIVE", "ToKen=SENSITIVE", "COOKIE: SENSITIVE",
                      "private_key: SENSITIVE", "AuThEnTiCaTiOn: SENSITIVE", "username: SENSITIVE",
                      "pass = SENSITIVE", "account : SENSITIVE", "auth : SENSITIVE", "user SENSITIVE",
                      "SENSITIVE\\u2028forged entry", "key = SENSITIVE", "id: SENSITIVE",
                      "Password: SENSITIVE", "ss://SENSITIVE", "a%3A%2F%2FSENSITIVE",
                      "a1025712-b2bc-49fa-8eb5-eab596a09000", "SENSITIVE\\r\\nforged entry",
                      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}) {
        decode.feed(std::string("{\"type\":\"warn\",\"payload\":\"") + text + "\"}\n");
        auto batch = inbox.take();
        CHECK(batch.size() == 1 && batch.front().text.empty());
        Logbook book;
        CHECK(append_core_logs(book, std::move(batch)));
        for (auto lang : {Language::zh, Language::en}) {
            CHECK(book.rows.front().text(lang) == tr(lang, "logs.withheld"));
            CHECK(book.rows.front().line(lang).find("SENSITIVE") == std::string::npos);
        }
    }
}

void lifecycle() {
    LogInbox inbox;
    for (int run = 0; run < 2; ++run) {
        std::stop_source stop;
        int attempts = 0;
        logs::follow(stop.get_token(), inbox, [&](std::stop_token, const Platform::LogSink& receive) -> Status {
            if (++attempts == 1) {
                receive(sample);
                receive(sample.substr(0, 12)); // A dropped socket cannot leak an incomplete message.
                return {Error::controller_unavailable};
            }
            receive(R"({"type":"debug","payload":"reconnected"})" "\n");
            stop.request_stop();
            receive(sample);
            return {Error::cancelled};
        });
        auto messages = inbox.take();
        CHECK(attempts == 2 && messages.size() == 2);
        CHECK(messages.front().level == LogMessage::Level::info && messages.back().text == "reconnected");
        CHECK(inbox.take().empty());
    }
}
} // namespace

int main() try {
    framing();
    filters();
    credentials();
    lifecycle();
    std::cout << "Offline core log tests passed\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
