#pragma once

#include "yaml_import.h"
#include "i18n.h"
#include <yaml.h>

#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <utility>

namespace fc::mihomo::detail {

using View = std::string_view;
struct Invalid { int line; std::string message; };

[[noreturn]] inline void fail(int line, View key) { throw Invalid{line, tr(key)}; }
[[noreturn]] inline void named(int line, View key, View value) {
    // Keep diagnostics bounded and do not echo values from unsupported fields.
    throw Invalid{line, tf(key, value.size() <= 80 && value.find_first_of("\n\r") == value.npos ? value : View("…"))};
}

struct Item {
    // Half-open UTF-8 byte offsets into the original source. Map entries
    // include key offsets in addition to their value's [begin, end).
    std::size_t begin = 0, end = 0, key_begin = 0, key_end = 0;
    int line = 0;
    bool flow = false, decorated = false, protected_tree = false;
    bool plain = false, tagged = false, merge = false;
    int anchor_id = 0, reference = 0;
    yaml_event_type_t kind{};
    std::string key, text;
    std::vector<Item> children;

    const Item* find(View name) const {
        for (const auto& child : children) if (child.key == name) return &child;
        return nullptr;
    }
    const Item& require(View name) const {
        if (const auto* v = find(name)) return *v;
        named(line, "yaml.import.missing", name);
    }
    const std::vector<Item>& list() const {
        if (kind != YAML_SEQUENCE_START_EVENT) fail(line, "yaml.import.list");
        return children;
    }
    void fields(std::initializer_list<View> allowed) const {
        if (kind != YAML_MAPPING_START_EVENT) fail(line, "yaml.import.map");
        for (const auto& child : children)
            if (std::ranges::find(allowed, child.key) == allowed.end())
                named(child.line, "yaml.import.unknown", child.key);
    }
    const std::string& scalar() const {
        if (kind != YAML_SCALAR_EVENT) fail(line, "yaml.import.text");
        return text;
    }
    int integer() const {
        int n = 0;
        const auto* last = scalar().data() + text.size();
        const auto [ptr, ec] = std::from_chars(text.data(), last, n);
        if (ec != std::errc{} || ptr != last || n < 0) fail(line, "yaml.import.int");
        return n;
    }
    int port(bool mixed = false) const {
        const auto n = integer();
        if (!n || n > 65535) fail(line, mixed ? "config.error.mixed_port" : "yaml.import.port");
        return n;
    }

    void read(View name, bool& flag) const {
        if (auto v = find(name)) {
            if (v->scalar() == "true") flag = true;
            else if (v->text == "false") flag = false;
            else fail(v->line, "yaml.import.flag");
        }
    }
    void read(View name, int& n) const { if (auto v = find(name)) n = v->integer(); }
    void read(View name, std::string& out) const { if (auto v = find(name)) out = v->scalar(); }
    void read(View name, std::vector<std::string>& out) const {
        if (auto v = find(name)) {
            out.clear();
            for (const auto& child : v->list()) out.push_back(child.scalar());
        }
    }
};

// Decode values only for inspection. Keep aliases opaque, never construct
// tagged objects, and use token positions to avoid serializing unrelated YAML.
class Reader {
    yaml_parser_t parser{};
    yaml_event_t event{};
    View source;
    std::size_t characters = 0, bytes = 0;
    int count = 0;

    // A new definition shadows the previous anchor. An alias may refer only
    // to a completed node, so back edges cannot form. Only a scalar used as
    // a mapping KEY needs its value resolved, for duplicate detection.
    struct Anchor {
        int open = 0;
        int id = 0;
        bool scalar = false;
        std::string key;
    };
    std::map<std::string, Anchor, std::less<>> anchors;
    std::size_t alias_key_bytes = 0;

    int line() const { return static_cast<int>(event.start_mark.line) + 1; }
    void next() {
        yaml_event_delete(&event);
        if (!yaml_parser_parse(&parser, &event))
            throw Invalid{static_cast<int>(parser.problem_mark.line) + 1,
                          tf("yaml.import.syntax", parser.problem_mark.column + 1)};
        if (++count > 524288) fail(line(), "yaml.import.limit");
    }

    // LibYAML counts Unicode code points (including both bytes of CRLF).
    // Walk marks once, in parse order, without an index per input byte.
    std::size_t offset(std::size_t index) {
        if (index < characters) fail(line(), "yaml.import.documents");
        while (characters < index) {
            if (bytes >= source.size()) fail(line(), "yaml.import.documents");
            do { ++bytes; }
            while (bytes < source.size() && (source[bytes] & 0xc0) == 0x80);
            ++characters;
        }
        return bytes;
    }

    Anchor* define(const yaml_char_t* name, const yaml_char_t* tag, Item& result) {
        result.protected_tree = result.decorated = name || tag;
        result.tagged = tag != nullptr;
        if (!name) return nullptr;
        auto& ref = anchors[reinterpret_cast<const char*>(name)];
        ref.id = result.anchor_id = ref.open = count;
        ref.scalar = result.kind == YAML_SCALAR_EVENT;
        if (ref.scalar) ref.key = result.text;
        return &ref;
    }
    void alias(Item& result, bool is_key) {
        auto it = anchors.find(reinterpret_cast<const char*>(event.data.alias.anchor));
        if (it == anchors.end() || it->second.open) fail(line(), "yaml.import.tag");
        result.protected_tree = result.decorated = true;
        result.reference = it->second.id;
        if (is_key) {
            if (!it->second.scalar) fail(line(), "yaml.import.text");
            alias_key_bytes += it->second.key.size();
            if (alias_key_bytes > max_import_bytes) fail(line(), "yaml.import.limit");
            result.text = it->second.key;
        }
    }

    void mapping(Item& result, int depth) {
        std::set<std::string> keys;
        for (next(); event.type != YAML_MAPPING_END_EVENT; next()) {
            if (event.type != YAML_SCALAR_EVENT && event.type != YAML_ALIAS_EVENT)
                fail(line(), "yaml.import.text");
            auto key = item(depth + 1, true);
            if (!keys.insert(key.text).second) fail(key.line, "yaml.import.duplicate");
            next();
            auto child = item(depth + 1);
            child.key_begin = key.begin;
            child.key_end = key.end;
            child.line = key.line;
            child.key = std::move(key.text);
            child.merge = key.plain && child.key == "<<";
            child.tagged |= key.tagged;
            if (key.protected_tree || child.key == "<<") child.protected_tree = true;
            result.protected_tree |= child.protected_tree;
            result.children.push_back(std::move(child));
        }
    }
    Item item(int depth, bool is_key = false) {
        if (depth > 64) fail(line(), "yaml.import.limit");
        const auto start = count;
        Item result;
        result.line = line();
        result.kind = event.type;
        result.begin = offset(event.start_mark.index);
        Anchor* anchor = nullptr;
        if (event.type == YAML_ALIAS_EVENT) {
            alias(result, is_key);
        } else if (event.type == YAML_SCALAR_EVENT) {
            auto& data = event.data.scalar;
            result.plain = data.style == YAML_PLAIN_SCALAR_STYLE;
            result.text.assign(reinterpret_cast<const char*>(data.value), data.length);
            anchor = define(data.anchor, data.tag, result);
        } else if (event.type == YAML_SEQUENCE_START_EVENT) {
            auto& data = event.data.sequence_start;
            result.flow = data.style == YAML_FLOW_SEQUENCE_STYLE;
            anchor = define(data.anchor, data.tag, result);
            for (next(); event.type != YAML_SEQUENCE_END_EVENT; next()) {
                auto child = item(depth + 1);
                result.protected_tree |= child.protected_tree;
                result.children.push_back(std::move(child));
            }
        } else if (event.type == YAML_MAPPING_START_EVENT) {
            auto& data = event.data.mapping_start;
            result.flow = data.style == YAML_FLOW_MAPPING_STYLE;
            anchor = define(data.anchor, data.tag, result);
            mapping(result, depth);
        } else fail(line(), "yaml.import.documents");
        if (anchor && anchor->open == start) anchor->open = 0;

        // A block end event points at the following sibling, past any blank
        // lines and comments. Only the last contained token belongs to us.
        result.end = !result.flow && !result.children.empty()
                   ? result.children.back().end : offset(event.end_mark.index);
        if (result.kind == YAML_SCALAR_EVENT &&
            (event.data.scalar.style == YAML_LITERAL_SCALAR_STYLE ||
             event.data.scalar.style == YAML_FOLDED_SCALAR_STYLE)) {
            while (result.end > result.begin &&
                   View(" \t\r\n").find(source[result.end - 1]) != View::npos) --result.end;
        }
        return result;
    }

public:
    explicit Reader(View src) : source(src) {
        if (src.empty()) fail(1, "yaml.import.map");
        if (src.size() > max_import_bytes || !yaml_parser_initialize(&parser)) fail(0, "yaml.import.limit");
        // Do not count the BOM as indentation on the first line.
        if (source.starts_with("\xef\xbb\xbf")) bytes = 3;
        yaml_parser_set_encoding(&parser, YAML_UTF8_ENCODING);
        yaml_parser_set_input_string(&parser, reinterpret_cast<const unsigned char*>(src.data() + bytes),
                                     src.size() - bytes);
    }
    ~Reader() { yaml_event_delete(&event); yaml_parser_delete(&parser); }
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;
    Item parse() {
        next(); // Stream start.
        next();
        if (event.type != YAML_DOCUMENT_START_EVENT) fail(line(), "yaml.import.documents");
        next();
        auto out = item(0);
        next(); // Document end.
        next();
        if (event.type != YAML_STREAM_END_EVENT) fail(line(), "yaml.import.documents");
        return out;
    }
};
} // namespace fc::mihomo::detail
