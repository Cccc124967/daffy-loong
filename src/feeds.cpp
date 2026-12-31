#include "feeds.h"
#include "feed_store.h"
#include "feed_rows.h"
#include "local_ini.h"
#include <filesystem>
#include <fstream>
#include <set>

namespace fc::feed {
void install_catalog_validation() {
    detail::check_cached_links = detail::rejected_links;
}

namespace {
Response from_disk(const std::string& location) {
    namespace fs = std::filesystem;
    const Response failed{{}, {}, "feed.fileError"};
    const fs::path path(std::u8string(location.begin(), location.end()));
#ifdef __APPLE__
    for (const auto& part : path) if (part == ".." || part == ".") return failed;
    Response result;
    const auto state = mac_storage::read(path, result.body, detail::max_body, false);
    if (state == mac_storage::Read::limit) return {{}, {}, "feed.limit"};
    if (state != mac_storage::Read::ok) return failed;
    if (result.body.empty()) return {{}, {}, "feed.empty"};
    return result;
#else
    const auto& name = path.native();
    if (name.size() < 4 || name.substr(1,2) != L":\\" || name.find(L':', 2) != name.npos ||
        name.find(L'\0') != name.npos || !path.is_absolute()) return failed;
    const auto drive = GetDriveTypeW(path.root_path().c_str());
    if (drive != DRIVE_FIXED && drive != DRIVE_REMOVABLE && drive != DRIVE_RAMDISK) return failed;
    auto current = path.root_path();
    for (const auto& part : path.relative_path()) {
        if (part == ".." || part == ".") return failed;
        current /= part;
        const auto flags = GetFileAttributesW(current.c_str());
        if (flags == INVALID_FILE_ATTRIBUTES || (flags & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)))
            return failed;
    }
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec) return failed;
    if (!size) return {{}, {}, "feed.empty"};
    if (size > detail::max_body) return {{}, {}, "feed.limit"};
    std::ifstream stream(path, std::ios::binary);
    Response result;
    result.body.resize(size);
    if (!stream.read(result.body.data(), std::streamsize(size)) || stream.peek() != EOF || stream.bad()) return failed;
    return result;
#endif
}
} // namespace

struct Service::Result {
    Change change;
    Snapshot snapshot;
    std::set<int> rejected;
    std::string error;
    int count = 0, skipped = 0;
    bool staged = false;
    ~Result() { if (staged) discard(change.id, change.version); }

    void work(const Transport& transport, std::stop_token stop) {
        if (!change.previous.empty()) {
            auto prior = read(change.id, change.previous);
            if (!prior) { error = "feed.cache"; return; }
            if (snapshot.location.empty() ||
                (snapshot.location == prior->location && snapshot.from_file == prior->from_file))
                snapshot = std::move(*prior);
            else {
                // A new provider may reuse another provider's display names.
                // Only exact endpoint matches may retain a saved route slot.
                snapshot.slots = std::move(prior->slots);
                for (auto& slot : snapshot.slots) slot.order = -1;
            }
        }
        if (stop.stop_requested()) return;
        if (!snapshot.from_file && !valid_url(snapshot.location)) { error = "feed.badUrl"; return; }
        auto reply = snapshot.from_file ? from_disk(snapshot.location) : transport(snapshot.location, stop);
        if (stop.stop_requested()) return;
        if (!reply.error.empty()) { error = reply.error; return; }
        auto parsed = detail::parse_for_cache(reply.body);
        if (!parsed.error.empty()) { error = parsed.error; return; }
        if (stop.stop_requested()) return;
        count = int(parsed.nodes.size());
        skipped = parsed.skipped;
        // Preserve a usable twin's permanent ID when two old links share a
        // label, protocol and server but only one has a supported transport.
        if (!rejected.empty())
            for (auto& slot : snapshot.slots)
                if (rejected.contains(slot.order)) slot.order = -1;
        change.same_content = !snapshot.legacy_links && rejected.empty() && !snapshot.body.empty() &&
                              snapshot.body == reply.body;
        if (!merge(snapshot, parsed.nodes)) { error = "feed.limit"; return; }
        snapshot.body = std::move(reply.body);
        snapshot.usage = reply.usage;
        snapshot.refreshed = std::time(nullptr);
        staged = stage(change.id, change.version, snapshot);
        if (!staged) { error = "feed.cache"; return; }
        // Validate the encrypted file before making it live. Only public
        // display fields cross back to the catalog.
        auto check = read(change.id, change.version);
        if (!check || check->location != snapshot.location || check->body != snapshot.body ||
            check->slots.size() != snapshot.slots.size()) error = "feed.cache";
        snapshot.location.clear();
        snapshot.body.clear();
    }
};

Service::Service(Transport transport) : fetch_(std::move(transport)) {}
Service::~Service() { stop(); }
void Service::stop() {
    if (job_.valid()) {
        stop_.request_stop();
        job_.wait();
        job_ = {};
        view_.busy = false;
        view_.error = "feed.cancelled";
    }
}
void Service::cancel(int ticket) {
    if (view_.busy && ticket == view_.ticket) stop_.request_stop();
}
int Service::refresh(int source) {
    if (source < 0) return 0;
    return start({}, {}, false, source);
}
int Service::add(std::string name, std::string location, bool from_file, int hours) {
    return start(std::move(name), std::move(location), from_file, -1, hours);
}

int Service::replace(int source, const NodeDraft& draft) {
    return start(draft.name, draft.link, draft.from_file, source, draft.refresh_hours, &draft);
}

// Per-feed, opt-in. Failed and cancelled attempts also wait a full interval
// so a bad endpoint cannot monopolize the shared transfer slot.
int Service::schedule(std::time_t now) {
    if (view_.busy || now <= 0) return 0;
    for (int i = 1; i < int(subscriptions().size()); ++i) {
        const auto& item = subscriptions()[i];
        if (!item.real() || !item.refresh_hours) continue;
        const auto interval = 3600 * item.refresh_hours;
        auto& last = attempts_[item.id];
        if (last > now) last = 0;
        if (now - std::max(item.refreshed, last) < interval) continue;
        const auto ticket = refresh(i);
        if (ticket) last = now;
        return ticket;
    }
    return 0;
}

int Service::start(std::string name, std::string location, bool from_file, int source,
                   int hours, const NodeDraft* replacement) {
    if (view_.busy) return 0;
    view_ = Status{view_.ticket == INT_MAX ? 1 : view_.ticket + 1, source};
    if (replacement && (source <= 0 || size_t(source) >= subscriptions().size() ||
        subscriptions()[source].id != replacement->target || subscriptions()[source].name != replacement->original_name ||
        subscriptions()[source].snapshot != replacement->previous_snapshot || ini::trim(location).empty() ||
        ini::trim(name).empty())) {
        view_.error = "feed.stale";
        return view_.ticket;
    }
    auto result = std::make_shared<Result>();
    view_.error = prepare(result->change, name, source);
    if (!view_.error.empty()) return view_.ticket;
    if (source > 0 && subscriptions()[source].unsupported_links)
        for (const auto& node : endpoints())
            if (node.source == source && node.subscription_node && node.retired && node.feed_order >= 0)
                result->rejected.insert(node.feed_order);
    if (hours != -1) result->change.hours = hours;
    if (!Subscription::valid_interval(result->change.hours)) {
        view_.error = "feed.stale";
        return view_.ticket;
    }
    if (source > 0 && !replacement) attempts_[result->change.id] = std::time(nullptr);
    result->snapshot.location = from_file ? std::move(location) : std::string(ini::trim(location));
    result->snapshot.from_file = from_file;
    try {
        stop_ = {};
        job_ = std::async(std::launch::async, [result, token = stop_.get_token(), transport = fetch_] {
            try { result->work(transport, token); }
            catch (...) { result->error = "feed.failed"; }
            return result;
        });
        view_.busy = true;
    } catch (...) { view_.error = "feed.failed"; }
    return view_.ticket;
}

std::optional<Home> Service::poll(const Home& current) {
    if (!job_.valid() || job_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return {};
    view_.busy = false;
    auto done = job_.get();
    view_.error = stop_.stop_requested() ? "feed.cancelled" : done->error;
    if (!view_.error.empty()) return {};
    if (!done->staged) { view_.error = "feed.failed"; return {}; }
    auto next = current;
    view_.error = publish(done->change, done->snapshot, next);
    if (!view_.error.empty()) return {};
    done->staged = false;
    if (!done->change.previous.empty()) discard(done->change.id, done->change.previous);
    view_.count = done->count;
    view_.skipped = done->skipped;
    return next;
}
} // namespace fc::feed
