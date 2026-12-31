#include "../src/http_reply.h"
#include "../src/readback.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc::core;
int checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) throw std::runtime_error(#expr); } while (false)

Result<std::string> parse(std::string_view message, std::size_t step = 2048, std::string_view path = {},
                          bool require_no_content = false) {
    http::Reply reply(path, nullptr, require_no_content);
    while (!message.empty() && !reply.done()) {
        const auto batch = message.substr(0, step);
        reply.feed(batch);
        message.remove_prefix(batch.size());
    }
    return std::move(reply).take();
}

void disable_tun() {
    const std::string token(64, 'b');
    std::string request;
    CHECK(!http::disable_tun_request(request, 0, token));
    CHECK(!http::disable_tun_request(request, 17892, token.substr(1)));
    CHECK(!http::disable_tun_request(request, 17892, token + "c"));
    CHECK(!http::disable_tun_request(request, 17892, token.substr(2) + "\r\n"));
    CHECK(request.empty());
    CHECK(http::disable_tun_request(request, 17892, token));
    CHECK(!http::disable_tun_request(request, 17892, token));
    const std::string body = R"({"tun":{"enable":false}})";
    CHECK(request == "PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1:17892\r\n"
        "Content-Type: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        "Authorization: Bearer " + token + "\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\n\r\n" + body);

    const auto path = http::disable_tun_path;
    CHECK(http::valid_path(path));
    for (const auto step : {1, 7, 4096}) {
        const auto read = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        CHECK(parse(read, step, path).value == "{}");
        const auto ok = parse("HTTP/1.1 204 No Content\r\n\r\n", step, path, true);
        CHECK(ok.ok() && ok.value.empty());
        for (const auto invalid : {
                read, "HTTP/1.1 202 Accepted\r\n\r\n", "HTTP/1.1 204 No Content\r\n",
                "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx",
                "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"}) {
            const auto result = parse(invalid, step, path, true);
            CHECK(result.status.error == Error::invalid_response && result.value.empty());
        }
        const auto denied = parse("HTTP/1.1 401 Unauthorized\r\n\r\n", step, path, true);
        CHECK(denied.status.error == Error::controller_auth && denied.status.native_code == 401);
        const auto redirect = parse("HTTP/1.1 302 Found\r\n\r\n", step, path, true);
        CHECK(redirect.status.error == Error::controller_http && redirect.status.native_code == 302);
    }
    CHECK(!parse("HTTP/1.1 204 No Content\r\n\r\nextra", 512, path, true).ok());
}

void reload() {
    const std::string token(64, 'c');
    const std::string source =
        "# 🌙 东京\r\nrules:\n  - \"MATCH,Tokyo\"\n"
        "secret: 'test-only'\n# slash \\ tab\t \"},\"path\":\"other\"\r\nX-Injected: false\n";
    CHECK(!http::valid_path(http::reload_path));
    std::string request;
    CHECK(http::reload_request(request, 17892, token, source));
    CHECK(request.starts_with("PUT /configs?force=true HTTP/1.1\r\nHost: 127.0.0.1:17892\r\n"));
    const auto end = request.find("\r\n\r\n");
    CHECK(end != request.npos);
    const auto headers = std::string_view(request).substr(0, end + 2);
    const auto body = std::string_view(request).substr(end + 4);
    CHECK(headers.find("\r\nContent-Type: application/json\r\n") != headers.npos);
    CHECK(headers.find("\r\nAuthorization: Bearer " + token + "\r\n") != headers.npos);
    CHECK(headers.find("\r\nContent-Length: " + std::to_string(body.size()) + "\r\n") != headers.npos);
    CHECK(headers.find("X-Injected") == headers.npos && headers.find("test-only") == headers.npos);
    CHECK(body.find_first_of("\t\r\n") == body.npos);
    const auto doc = readback::parse(body);
    CHECK(doc);
    const auto root = yyjson_doc_get_root(doc.get());
    CHECK(readback::object(root) && yyjson_obj_size(root) == 1);
    CHECK(readback::string(yyjson_obj_get(root, "payload")) == source);

    CHECK(!http::reload_request(request, 17892, token, source));
    request.clear();
    CHECK(!http::reload_request(request, 0, token, source));
    CHECK(!http::reload_request(request, 17892, "a", source));
    CHECK(!http::reload_request(request, 17892, token.substr(2) + "\r\n", source));
    CHECK(!http::reload_request(request, 17892, token, {}));
    CHECK(!http::reload_request(request, 17892, token, std::string("a\0b", 3)));
    CHECK(!http::reload_request(request, 17892, token, std::string(http::yaml_limit + 1, 'x')));
    CHECK(request.empty());
    CHECK(http::reload_request(request, 17892, token, std::string(http::yaml_limit, '\n')));
    CHECK(request.size() > 2 * http::yaml_limit && request.size() < 2 * http::yaml_limit + 320);

    for (auto step : {1, 7, 4096}) {
        auto ok = parse("HTTP/1.1 204 No Content\r\nDate: test\r\n\r\n", step, http::reload_path);
        CHECK(ok.ok() && ok.value.empty());
        for (const auto invalid : {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 202 Accepted\r\n\r\n",
                "HTTP/1.1 204 No Content\r\n",
                "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx",
                "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"}) {
            const auto result = parse(invalid, step, http::reload_path);
            CHECK(result.status.error == Error::invalid_response && result.value.empty());
        }
        auto denied = parse("HTTP/1.1 401 Unauthorized\r\n\r\n", step, http::reload_path);
        CHECK(denied.status.error == Error::controller_auth);
        auto bad = parse("HTTP/1.1 400 Bad Request\r\n\r\nsecret: test-only", step, http::reload_path);
        CHECK(bad.status.error == Error::controller_http && bad.status.native_code == 400 && bad.value.empty());
    }
    CHECK(!parse("HTTP/1.1 204 No Content\r\n\r\nextra", 512, http::reload_path).ok());
}

void frames() {
    const std::string status = "HTTP/1.1 200 OK\r\n";
    const auto fixed = status + "cOnTenT-LeNgTh:\t7 \r\nConnection: keep-alive\r\n\r\n{\"a\":3}";
    const auto chunked = status + "Transfer-Encoding: Chunked\r\n\r\n"
        "1\r\n{\r\n5;example=ok\r\n\"a\":3\r\n1\r\n}\r\n0\r\nX-Example: yes\r\n\r\n";
    for (const std::size_t step : {1, 2, 7, 32, 8192}) {
        const auto exact = parse(fixed, step);
        CHECK(exact.ok() && exact.value == "{\"a\":3}");
        const auto chunks = parse(chunked, step);
        CHECK(chunks.ok() && chunks.value == exact.value);
        const auto closed = parse("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}", step);
        CHECK(closed.ok() && closed.value == "{}");
    }
    http::Reply framed;
    framed.feed(fixed);
    CHECK(framed.done());
    CHECK(parse(status + "Content-Length: 0\r\n\r\n").ok());
    CHECK(parse("HTTP/1.1 204 No Content\r\n\r\n").ok());
    const auto auth = parse("HTTP/1.1 401 Unauthorized\r\n\r\nnot a diagnostic");
    CHECK(auth.status.error == Error::controller_auth && auth.status.native_code == 401 && auth.value.empty());
    CHECK(parse("HTTP/1.1 403 Forbidden\r\n\r\n").status.error == Error::controller_auth);
    const auto redirect = parse("HTTP/1.1 302 Found\r\nLocation: https://test.invalid/\r\n\r\n");
    CHECK(redirect.status.error == Error::controller_http && redirect.status.native_code == 302);
    CHECK(parse("HTTP/1.1 503 Unavailable\r\n\r\n").status.error == Error::controller_http);
}

void bad_frames() {
    for (const auto malformed : {
            "", "HTTP/1.1 200", "HTTP/1.1 200 OK\n\n{}", "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 2000 Bad\r\n\r\n", "HTTP/1.1 xxx\r\n\r\n",
            "HTTP/1.1 200 OK\r\n Content-Length: 1\r\n\r\na",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\na",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\na",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nxxx",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx!\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra"}) {
        const auto result = parse(malformed);
        CHECK(result.status.error == Error::invalid_response && result.value.empty());
    }
}

void bounds() {
    const std::string payload(http::body_limit, 'x');
    const std::string status = "HTTP/1.1 200 OK\r\n";
    const auto encoded = status + "Transfer-Encoding: chunked\r\n\r\n80000\r\n" + payload + "\r\n";
    CHECK(parse(encoded + "0\r\n\r\n").value == payload);
    CHECK(!parse(encoded + "1\r\nx\r\n0\r\n\r\n").ok());
    CHECK(!parse(status + "\r\n" + payload + "x").ok());
    CHECK(!parse(status + "Content-Length: 524289\r\n\r\n").ok());
    CHECK(!parse(status + "X: " + std::string(8192, 'x') + "\r\n\r\n").ok());
    std::string metadata;
    for (int n = 0; n < 14000; ++n) metadata += "1\r\nx\r\n"; // 5 framing bytes per chunk
    CHECK(!parse(status + "Transfer-Encoding: chunked\r\n\r\n" + metadata + "0\r\n\r\n").ok());
}

void paths() {
    CHECK(http::valid_path("/version"));
    CHECK(http::valid_path("/configs"));
    CHECK(http::valid_path("/connections"));
    CHECK(http::valid_path("/proxies/%E8%8A%82%E7%82%B9%201/delay?url=https%3A%2F%2Ftest.invalid%2F&timeout=2500"));
    for (const auto path : {"", "https://test.invalid/version", "//host/version", "/configs?abc",
                            "/connections?interval=1", "/connections/", "/connections/id",
                            "/version\r\nHost: bad", "/proxies//delay", "/proxies/x/delay#bad",
                            "/proxies/../delay", "/proxies/p/other/delay", "/proxies/p/delay?url=\nx",
                            "/proxies/p%/delay", "/proxies/%0A/delay", "/proxies/a b/delay"})
        CHECK(!http::valid_path(path));
}

void metrics() {
    const auto before = std::chrono::steady_clock::now();
    const auto sample = readback::metrics(
        R"({"downloadTotal":9223372036854775807,"uploadTotal":4294967300,"memory":0,"connections":[{"id":"x"},{"metadata":{"x":42}}]})");
    CHECK(sample && sample->connections == 2 && sample->upload_total == 4294967300ULL &&
          sample->download_total == INT64_MAX && sample->sampled_at >= before);
    for (const auto empty : {"null", "[]"}) {
        const auto zero = readback::metrics(std::string(R"({"downloadTotal":0,"uploadTotal":0,"connections":)") +
                                            empty + "}");
        CHECK(zero && zero->connections == 0 && !zero->download_total && !zero->upload_total);
    }
    for (const auto invalid : {
            "", "null", "{}",
            R"({"downloadTotal":0,"uploadTotal":0})",
            R"({"downloadTotal":0,"uploadTotal":-1,"connections":null})",
            R"({"downloadTotal":0,"uploadTotal":9223372036854775808,"connections":[]})",
            R"({"downloadTotal":0,"uploadTotal":0,"uploadTotal":1,"connections":[]})",
            R"({"downloadTotal":1.5,"uploadTotal":0,"connections":[]})",
            R"({"downloadTotal":"2","uploadTotal":0,"connections":null})",
            R"({"downloadTotal":0,"uploadTotal":0,"connections":{}})",
            R"({"downloadTotal":0,"uploadTotal":0,"connections":[false]})"})
        CHECK(!readback::metrics(invalid));
    const auto large = std::string(R"({"downloadTotal":12,"uploadTotal":3,"connections":[{"id":")") +
                       std::string(http::body_limit, 'x') + R"("}]})";
    http::Reply reply("/connections");
    reply.feed("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(large.size()) + "\r\n\r\n" + large);
    CHECK(reply.done() && readback::metrics(std::move(reply).take().value).has_value());
    http::Reply excessive("/connections");
    excessive.feed("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(http::connections_limit + 1) + "\r\n\r\n");
    CHECK(excessive.done() && !std::move(excessive).take().ok());
}
} // namespace

int main() {
    try {
        frames();
        reload();
        disable_tun();
        bad_frames();
        bounds();
        paths();
        metrics();
        std::cout << checks << " offline HTTP checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "HTTP check failed: " << error.what() << '\n';
        return 1;
    }
}
