#pragma once
#include "feed_fetch.h"
#include "home_model.h"
#include "node_draft.h"
#include <future>

namespace fc::feed {
// Call before the desktop's first catalog load, before starting workers.
void install_catalog_validation();

struct Status {
    int ticket = 0, source = -1;
    bool busy = false;
    std::string error;
    int count = 0, skipped = 0;
    bool operator==(const Status&) const = default;
    bool refreshing(int index) const { return busy && source == index; }
};

class Service {
public:
    using Transport = std::function<Response(const std::string&,std::stop_token)>;
    explicit Service(Transport transport);
    ~Service();
    int add(std::string name, std::string location, bool from_file, int hours = 0);
    int replace(int source, const NodeDraft& draft);
    int refresh(int source);
    int schedule(std::time_t now);
    void cancel(int ticket);
    void stop();
    const Status& status() const { return view_; }
    // On the UI thread only. Return a new home only after a durable commit.
    std::optional<Home> poll(const Home& current);
private:
    struct Result;
    Transport fetch_;
    Status view_;
    std::stop_source stop_;
    std::future<std::shared_ptr<Result>> job_;
    std::map<std::string, std::time_t> attempts_;
    int start(std::string name, std::string location, bool from_file, int source,
              int hours = -1, const NodeDraft* replacement = nullptr);
};

// Only the production desktop links the following entry points.
Service& service();
std::string choose_file();
} // namespace fc::feed
