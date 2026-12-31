#pragma once

#include "artwork.h"
#include <dsl/runtime/window_ref.h>
#include <include/ui_capabilities.h>
#include <include/ui_rich_text.h>
#include <include/ui_text_edit.h>
#include <charconv>
#include <string_view>
#include <vector>

namespace fc::yaml_editor {

inline bool apply(saya::jmn::TextEditState& edit, const ::jmn::dsl_runtime::WindowRef& window,
                  saya::jmn::TextEditCommand cmd, bool extend, bool editing) {
    using enum saya::jmn::TextEditCommand;
    switch (cmd) {
    case Copy: if (edit.has_selection()) window.set_clipboard_text(edit.selected_text()); break;
    case Cut:
        if (editing && edit.has_selection() && window.set_clipboard_text(edit.selected_text())) edit.erase_selection();
        break;
    case Paste: if (editing) edit.paste_multiline(window.clipboard_text()); break;
    case SelectAll: edit.select_all(); break;
    case Undo: if (editing) edit.undo(); break;
    case Redo: if (editing) edit.redo(); break;
    case MoveLeft: edit.move_backward(extend); break;
    case MoveRight: edit.move_forward(extend); break;
    case WordLeft: edit.move_word_backward(extend); break;
    case WordRight: edit.move_word_forward(extend); break;
    case DocStart: edit.move_to_start(extend); break;
    case DocEnd: edit.move_to_end(extend); break;
    case ParagraphStart: edit.move_to_line_start(extend); break;
    case ParagraphEnd: edit.move_to_line_end(extend); break;
    case DeleteBackward: if (editing) edit.erase_backward(); break;
    case DeleteForward: if (editing) edit.erase_forward(); break;
    case DeleteWordBackward: if (editing) edit.erase_word_backward(); break;
    case DeleteWordForward: if (editing) edit.erase_word_forward(); break;
    case DeleteToStart: if (editing) edit.erase_to_line_start(); break;
    case DeleteToEnd: if (editing) edit.erase_to_end(); break;
    case DeleteToParagraphEnd: if (editing) edit.erase_to_line_end(); break;
    case CancelSelection:
        if (!edit.has_selection()) return false;
        edit.select(edit.caret(), edit.caret());
        break;
    default: return false;
    }
    return true;
}

// Highlight incomplete input too. This lexer never validates, formats or emits
// configuration. Stored bytes and caret offsets remain owned by TextEditState.
using Spans = std::vector<saya::jmn::RichTextSpan>;
using Text = std::string_view;

inline bool space(char c) { return c == ' ' || c == '\t'; }
inline bool quote(char c) { return c == '"' || c == '\''; }
inline bool literal(Text value) {
    if (value == "true" || value == "false" || value == "null" || value == "~" ||
        value == "True" || value == "False" || value == "TRUE" || value == "FALSE") return true;
    if (value.empty()) return false;
    double number;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, number);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

inline std::size_t quoted_end(Text s) {
    for (std::size_t i = 1; i < s.size(); ++i) {
        if (s.front() == '"' && s[i] == '\\') ++i;
        else if (s[i] == s.front()) {
            if (s[i] == '\'' && i + 1 < s.size() && s[i + 1] == '\'') ++i;
            else return i + 1;
        }
    }
    return s.size();
}

inline Spans highlight(Text yaml, bool dark, bool rules = false) {
    const auto key = rgb(dark ? 0x8EC4FF : 0x1C59AF);
    const auto text = rgb(dark ? 0x78E1BF : 0x076E55);
    const auto number = rgb(dark ? 0xFFC384 : 0xA2450C);
    const auto keyword = rgb(dark ? 0xCAB1FF : 0x743EB4);
    const auto comment = rgb(dark ? 0x93A4BC : 0x60708A);
    const auto symbol = rgb(dark ? 0xBCCAE1 : 0x536788);
    Spans spans;
    auto emit = [&](Text part, saya::ColorF color) {
        if (part.empty()) return;
        if (spans.empty() || spans.back().m_color != color) spans.emplace_back().m_color = color;
        spans.back().m_text.append(part);
    };
    auto scalar = [&](Text word, bool rule) {
        if (rule) {
            if (quote(word.front())) {
                emit(word.substr(0, 1), text);
                word.remove_prefix(1);
            }
            const auto comma = word.find(',');
            if (comma != Text::npos) {
                emit(word.substr(0, comma), keyword);
                word.remove_prefix(comma);
            }
            emit(word, text);
        } else if (literal(word)) emit(word, number);
        else if (word == "rule" || word == "global" || word == "direct" || word == "DIRECT" ||
                 word == "REJECT" || word == "select" || word == "url-test" || word == "fallback" ||
                 word == "load-balance" || word == "redir-host" || word == "fake-ip" ||
                 word == "socks5" || word == "http" || word == "ss" || word == "vmess" ||
                 word == "trojan" || word == "vless" || word == "hysteria2") emit(word, keyword);
        else emit(word, text);
    };
    int flow = 0;
    while (!yaml.empty()) {
        const auto n = yaml.find_first_of("\r\n");
        auto line = yaml.substr(0, n);
        if (!line.empty() && !space(line[0]) && line[0] != '#' && line[0] != '-' && flow == 0)
            rules = line.starts_with("rules:") || line.starts_with("sub-rules:");
        while (!line.empty()) {
            const char c = line.front();
            if (c == '#') { emit(line, comment); break; }
            if (c == '[' || c == '{') ++flow;
            if ((c == ']' || c == '}') && flow) --flow;
            if (space(c) || Text("[]{},:").find(c) != Text::npos ||
                (c == '-' && (line.size() == 1 || space(line[1])))) {
                emit(line.substr(0, 1), symbol);
                line.remove_prefix(1);
                continue;
            }
            std::size_t end = 0;
            if (quote(c)) end = quoted_end(line);
            else while (end < line.size()) {
                const char ch = line[end];
                if ((ch == ':' && (end + 1 == line.size() || space(line[end + 1]))) ||
                    (ch == '#' && end && space(line[end - 1])) ||
                    (flow && Text(",]}").find(ch) != Text::npos)) break;
                ++end;
            }
            const bool mapping = end < line.size() && line[end] == ':';
            Text token = line.substr(0, end);
            while (!token.empty() && space(token.back())) token.remove_suffix(1);
            if (mapping) emit(token, key);
            else scalar(token, rules);
            emit(line.substr(token.size(), end - token.size()), symbol);
            line.remove_prefix(end);
        }
        if (n == Text::npos) break;
        const bool pair = yaml[n] == '\r' && n + 1 < yaml.size() && yaml[n + 1] == '\n';
        // Match MultilineMeasurements' lone-CR normalisation. Preserve CRLF.
        emit(pair ? "\r\n" : "\n", symbol);
        yaml.remove_prefix(n + (pair ? 2 : 1));
    }
    return spans;
}

struct Portion {
    float top = 0;
    Spans spans;
    bool operator==(const Portion&) const = default;
};

// Native row boundaries use UTF-16. TextEditState supplies validated UTF-8.
inline std::size_t byte_index(Text s, std::size_t units) {
    std::size_t i = 0;
    while (units && i < s.size()) {
        const auto ch = static_cast<unsigned char>(s[i]);
        i += ch < 0x80 ? 1 : ch < 0xE0 ? 2 : ch < 0xF0 ? 3 : 4;
        units -= ch >= 0xF0 && units > 1 ? 2 : 1;
    }
    return std::min(i, s.size());
}

inline Portion portion(const saya::jmn::TextEditState& edit, bool dark, const saya::jmn::MultilineLayout& layout,
                       const saya::jmn::ScrollMetrics& scroll) {
    const auto marked = edit.composing() ? edit.display_text() : std::string{};
    Text body = edit.composing() ? Text(marked) : Text(edit.text());
    Portion result;
    std::size_t start = 0;
    bool rules = false;
    // Keep the complete document in the editor, but only shape coloured text
    // for visible rows and a margin when editing large configurations.
    if (body.size() > 16384) {
        const float h = std::max(500.f, scroll.viewport_height);
        auto first = layout.line_edge(layout.multiline_index_at(0, std::max(0.f, scroll.y - h)), false);
        auto last = layout.line_edge(layout.multiline_index_at(0, scroll.y + 2 * h), true);
        result.top = layout.caret_rect(first).y;
        start = byte_index(body, first.index);
        rules = body.substr(0, start).find("rules:") != Text::npos;
        body.remove_prefix(start);
        body = body.substr(0, byte_index(body, last.index - first.index));
    }
    const auto cursor = edit.before_selection().size();
    if (!edit.composing() || cursor < start || cursor > start + body.size())
        result.spans = highlight(body, dark, rules);
    else {
        result.spans = highlight(body.substr(0, cursor - start), dark, rules);
        auto& active = result.spans.emplace_back();
        active.m_text = edit.preedit_text();
        active.m_color = rgb(dark ? 0xAACFFF : 0x1456B5);
        for (auto& s : highlight(body.substr(cursor - start + active.m_text.size()), dark, rules))
            result.spans.push_back(std::move(s));
    }
    return result;
}

} // namespace fc::yaml_editor
