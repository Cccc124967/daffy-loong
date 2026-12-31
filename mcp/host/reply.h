#pragma once

#include <yyjson.h>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fc::mcp::json {

inline void require(bool ok) {
    if (!ok) throw std::runtime_error("JSON construction failed");
}

// Values are copied because response fields often use temporary decimal strings.
struct Object {
    yyjson_mut_doc* doc;
    yyjson_mut_val* obj;
    void text(const char* key, std::string_view value) const {
        require(yyjson_mut_obj_add_strncpy(doc, obj, key, value.data(), value.size()));
    }
    void decimal(const char* key, std::uint64_t value) const { text(key, std::to_string(value)); }
    void number(const char* key, std::int64_t value) const {
        require(yyjson_mut_obj_add_int(doc, obj, key, value));
    }
    void flag(const char* key, bool value) const {
        require(yyjson_mut_obj_add_bool(doc, obj, key, value));
    }
};

class Reply {
    std::unique_ptr<yyjson_mut_doc, decltype(&yyjson_mut_doc_free)> doc_{yyjson_mut_doc_new(nullptr), yyjson_mut_doc_free};
    Object root_{doc_.get(), nullptr};
public:
    explicit Reply(const std::string& id) {
        require(doc_ != nullptr);
        root_.obj = yyjson_mut_obj(doc_.get());
        require(root_.obj != nullptr);
        yyjson_mut_doc_set_root(doc_.get(), root_.obj);
        root_.number("v", 1);
        root_.text("id", id);
    }
    Object data() {
        root_.flag("ok", true);
        auto obj = yyjson_mut_obj_add_obj(doc_.get(), root_.obj, "data");
        require(obj != nullptr);
        return {doc_.get(), obj};
    }
    std::string error(const char* reason) {
        root_.flag("ok", false);
        root_.text("error", reason);
        return finish();
    }
    std::string finish() {
        std::unique_ptr<char, decltype(&std::free)> bytes(
            yyjson_mut_write(doc_.get(), YYJSON_WRITE_NOFLAG, nullptr), std::free);
        require(bytes != nullptr);
        return bytes.get();
    }
};

} // namespace fc::mcp::json
