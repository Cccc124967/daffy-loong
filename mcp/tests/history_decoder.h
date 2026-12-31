#pragma once

#include "wire.h"
#include <cassert>
#include <string>

namespace plan_test {

inline void check_history_decoder() {
    using fc::mcp::Tool;
    const auto parse = [](const std::string& tool, const std::string& args) {
        return fc::mcp::decode(R"({"v":1,"id":"12345678901234567890123456789012","tool":")" +
                               tool + R"(","args":)" + args + "}");
    };
    const std::string id = "0123456789abcdef0123456789abcdef";
    const std::string selector = R"("history_id":")" + id + '"';
    const std::string fields = R"("revision":"18446744073709551615","board":1000000)";
    const auto history = parse("list_wire_history", R"({"board":1,"revision":"0"})");
    assert(history && history->tool == Tool::history && history->board == 1 &&
           history->revision == "0" && history->history_id.empty());
    assert(!parse("list_wire_history", "{" + fields + "," + selector + "}"));

    for (const std::string tool : {"list_wire_history", "preview_wire_rollback", "propose_wire_rollback"}) {
        const bool listing = tool == "list_wire_history";
        const auto suffix = listing ? std::string{} : "," + selector;
        const auto request = parse(tool, "{" + fields + suffix + "}");
        assert(request && request->revision == "18446744073709551615" && request->board == 1'000'000);
        for (const auto* invalid : {
                R"("board":1)", R"("revision":"1")", R"("revision":1,"board":1)",
                R"("revision":"01","board":1)", R"("revision":"18446744073709551616","board":1)",
                R"("revision":"1","board":0)", R"("revision":"1","board":1000001)",
                R"("revision":"1","board":1.0)", R"("revision":"1","board":"1")",
                R"("revision":"1","board":null)", R"("revision":"1","board":1,"bo\u0061rd":2)"})
            assert(!parse(tool, std::string("{") + invalid + suffix + "}"));
        for (const auto* extra : {R"("offset":0)", R"("limit":25)", R"("approve":true)", R"("relays":[])"})
            assert(!parse(tool, "{" + fields + suffix + "," + extra + "}"));
        if (listing) continue;
        assert(request->tool == (tool == "preview_wire_rollback" ? Tool::rollback_preview : Tool::rollback_propose));
        assert(request->history_id == id && request->ticket.empty());
        assert(!parse(tool, "{" + fields + "}"));
        assert(!parse(tool, "{" + fields + suffix + suffix + "}"));
        assert(!parse(tool, "{" + fields + R"(,"ticket":")" + id + R"("})"));
        for (const auto* invalid : {"null", "123", R"("0123456789abcdef0123456789abcde")",
                                   R"("0123456789abcdef0123456789abcdef0")",
                                   R"("0123456789abcdef0123456789abcdeF")",
                                   R"("0123456789abcdef0123456789abcde\u0000")"})
            assert(!parse(tool, "{" + fields + R"(,"history_id":)" + invalid + "}"));
    }

    const std::string status = "get_wire_rollback_status";
    const std::string ticket = R"("ticket":")" + id + '"';
    const auto query = parse(status, "{" + ticket + "}");
    assert(query && query->tool == Tool::rollback_status && query->ticket == id && query->history_id.empty());
    assert(!parse(status, "{" + selector + "}"));
    assert(!parse(status, "{" + ticket + "," + ticket + "}"));
    assert(!parse(status, "{" + ticket + "," + fields + "}"));
    assert(!parse(status, R"({"ticket":"0123456789abcdef0123456789abcdeF"})"));
    assert(!parse(status, R"({"ticket":null})"));
}

} // namespace plan_test
