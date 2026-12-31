#pragma once
#include "i18n.h"
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace fc {

enum class NoticeLevel { success, warning, error };

// Carry translation keys, never clipboard contents, endpoints or raw errors.
struct TitleNotice {
    NoticeLevel level = NoticeLevel::success;
    std::string key, file;
    int id = 0;
    bool operator==(const TitleNotice&) const = default;
    std::string text(Language lang) const {
        return file.empty() ? tr(lang, key) : tf(lang, key, file);
    }
    int duration() const {
        return level == NoticeLevel::success ? 2300 : level == NoticeLevel::warning ? 3400 : 4400;
    }
};

// One UI-thread channel per window. The listener is a weak JMN view callback.
// Before the title mounts only the latest result needs to be retained.
class TitleFeedback {
    using Receiver = std::function<void(TitleNotice)>;
    struct Channel {
        Receiver receiver;
        std::optional<TitleNotice> pending;
    };
    std::shared_ptr<Channel> channel = std::make_shared<Channel>();

    void send(TitleNotice message) const {
        if (channel->receiver) channel->receiver(std::move(message));
        else channel->pending = std::move(message);
    }
public:
    bool operator==(const TitleFeedback&) const = default;
    void listen(Receiver receiver) const {
        channel->receiver = std::move(receiver);
        if (auto pending = std::exchange(channel->pending, std::nullopt))
            channel->receiver(std::move(*pending));
    }
    void success(std::string key) const { send({NoticeLevel::success, std::move(key), {}}); }
    void warning(std::string key, std::string field = {}) const {
        send({NoticeLevel::warning, std::move(key), std::move(field)});
    }
    void error(std::string key, std::string field = {}) const { send({NoticeLevel::error, std::move(key), std::move(field)}); }
    void io_error(std::string file) const { send({NoticeLevel::error, "shell.io", std::move(file)}); }
    void copied(bool ok) const { ok ? success("notice.copied") : error("notice.copy_failed"); }
    void saved(bool ok) const { ok ? success("notice.settings_saved") : error("notice.settings_failed"); }
};

// A replacement and the outgoing line may coexist during the short slide.
// Identical results extend the timer without replaying the entrance animation.
struct TitleMessages {
    std::vector<TitleNotice> lines;
    int ticket = 0, current = 0;
    bool operator==(const TitleMessages&) const = default;
    int duration() const { return current ? lines.back().duration() : 0; }
    TitleMessages show(TitleNotice value) const {
        TitleMessages next;
        next.ticket = ticket == 1000000000 ? 1 : ticket + 1;
        if (current) {
            const auto& last = lines.back();
            next.lines.push_back(last);
            if (last.level == value.level && last.key == value.key && last.file == value.file) {
                next.current = current;
                return next;
            }
        }
        value.id = next.current = next.ticket;
        next.lines.push_back(std::move(value));
        return next;
    }
    TitleMessages hide() const {
        auto next = *this;
        next.current = 0;
        return next;
    }
    TitleMessages retire(int id) const {
        auto next = *this;
        if (id != current) std::erase_if(next.lines, [id](const auto& line) { return line.id == id; });
        return next;
    }
};

} // namespace fc
