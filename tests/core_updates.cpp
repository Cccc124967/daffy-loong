#include "core_updates.h"
#include "update_sandbox.h"

#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <thread>
#include <utility>

namespace {
using namespace fc::core::update;
using namespace std::chrono_literals;
using fc::CoreTask;
using fc::CoreView;
using fc::CoreUpdates;
using Op = Operation;
constexpr auto arch = Architecture::amd64;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

struct Package {
    std::string version, image, archive, url, metadata;

    explicit Package(std::string tag) : version(std::move(tag)) {
        image = test::fake_pe(arch) + version;
        archive = test::fake_zip("mihomo-windows-amd64-v1.exe", image);
        const auto hash = sha256(archive);
        CHECK(hash.ok());
        const auto name = "mihomo-windows-amd64-v1-" + version + ".zip";
        url = "https://github.com/MetaCubeX/mihomo/releases/download/" + version + "/" + name;
        metadata = R"({"tag_name":")" + version +
            R"(","draft":false,"prerelease":false,"assets":[{"name":")" + name +
            R"(","state":"uploaded","size":)" + std::to_string(archive.size()) +
            R"(,"browser_download_url":")" + url + R"(","digest":"sha256:)" + hash.value + R"("}]})";
    }
};

struct Feed {
    const Package first{"v1.9.9"}, second{"v1.10.0"};
    std::atomic<bool> upgrade{}, offline{}, corrupt{}, hold{}, waiting{};
    std::atomic<unsigned> checks{}, downloads{}, unexpected{};
};

// Addresses are only compared to fixture strings. No URL is opened.
class MemorySource final : public Source {
    Feed& feed;
public:
    explicit MemorySource(Feed& f) : feed(f) {}
    Result<std::string> get(std::string_view url, std::size_t limit, std::chrono::milliseconds budget,
                            const Cancelled& cancelled, const Progress& progress) override {
        const auto& package = feed.upgrade ? feed.second : feed.first;
        if (url == "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest" &&
            budget > 0ms && limit >= package.metadata.size()) {
            ++feed.checks;
            if (feed.offline) return {{Error::transport}};
            return {{}, package.metadata};
        }
        if (url != package.url || limit != package.archive.size() || budget <= 0ms) {
            ++feed.unexpected;
            return {{Error::invalid_options}};
        }
        ++feed.downloads;
        if (feed.offline) return {{Error::transport}};
        progress(package.archive.size() / 2);
        if (feed.hold) {
            const auto end = std::chrono::steady_clock::now() + 5s;
            feed.waiting = true;
            while (feed.hold && !cancelled() && std::chrono::steady_clock::now() < end)
                std::this_thread::sleep_for(1ms);
            feed.waiting = false;
            if (cancelled()) return {{Error::cancelled}};
            if (feed.hold) return {{Error::timeout}};
        }
        auto bytes = package.archive;
        if (feed.corrupt) bytes.back() ^= 1;
        progress(bytes.size());
        return {{}, std::move(bytes)};
    }
};

template<class Predicate> void wait_for(Predicate done) {
    const auto end = std::chrono::steady_clock::now() + 7s;
    while (!done()) {
        CHECK(std::chrono::steady_clock::now() < end);
        std::this_thread::sleep_for(2ms);
    }
}

struct Fixture {
    test::Sandbox box;
    Feed feed;
    const std::wstring first = box.binary(L"v1.9.9", feed.first.image);
    const std::wstring second = box.binary(L"v1.10.0", feed.second.image);
    std::shared_ptr<Updater> worker;
    CoreUpdates service;

    void start(bool automatic) {
        service.stop();
        worker.reset();
        worker = std::make_shared<Updater>(Options{box.dir, arch}, std::make_unique<MemorySource>(feed));
        service.start(worker, automatic);
    }

    CoreView finish(Op operation, Error expected = Error::none) {
        wait_for([&] {
            const auto s = worker->snapshot();
            return s.ready() && s.last == operation;
        });
        const auto status = worker->snapshot();
        CHECK(status.result.error == expected && !feed.unexpected);
        auto view = service.view();
        CHECK(!view.busy && !view.cancellable && !view.summary.empty() && !view.detail.empty());
        CHECK(view.progress >= 0 && view.progress <= 1);
        if (operation == Op::automatic || operation == Op::inspect) CHECK(view.completion_key.empty());
        else if (expected == Error::cancelled) CHECK(view.completion_key == "notice.update_cancel");
        else CHECK(!view.completion_key.empty());
        if (expected == Error::none || expected == Error::cancelled) CHECK(!view.error);
        else if (expected != Error::not_installed) CHECK(view.error);
        return view;
    }

    CoreView request(CoreTask task, Op operation, Error expected = Error::none) {
        CHECK(service.request(task));
        return finish(operation, expected);
    }

    void seed() {
        CHECK(Storage(box.dir, arch).install({}, feed.first.version, feed.first.image).ok());
        feed.upgrade = true;
    }

    void scheduled() {
        const auto s = worker->snapshot();
        CHECK(s.automatic && s.interval == 24h && s.next_check);
        const auto delay = *s.next_check - std::chrono::system_clock::now();
        CHECK(delay > 23h && delay <= 24h);
        const auto view = service.view();
        CHECK(view.automatic && !view.next_check.empty());
        service.configure(true);
        CHECK(worker->snapshot().revision == s.revision);
        CHECK(worker->snapshot().next_check == s.next_check);
    }
};

void manual() {
    Fixture f;
    CHECK(!f.service.request(CoreTask::check));
    f.start(false);
    auto view = f.finish(Op::inspect);
    CHECK(view.current.empty() && view.previous.empty() && view.latest.empty() && view.downloaded.empty());
    CHECK(!view.available && !view.can_download && !view.can_install && !view.can_rollback);
    CHECK(f.worker->request_install(view.revision).error == Error::conflict);
    CHECK(f.worker->request_rollback(view.revision).error == Error::conflict);
    CHECK(!view.automatic && !f.feed.checks && !f.feed.downloads);
    for (const auto task : {CoreTask::download, CoreTask::install, CoreTask::rollback, CoreTask::cancel})
        CHECK(!f.service.request(task));
    f.service.configure(false);
    CHECK(!f.worker->snapshot().next_check && !f.feed.checks);

    view = f.request(CoreTask::check, Op::check);
    CHECK(view.latest == f.feed.first.version && view.current.empty() && view.available);
    CHECK(view.can_download && !view.can_install && f.feed.checks == 1 && !f.feed.downloads);
    CHECK(!f.service.request(CoreTask::install));
    f.feed.hold = true;
    CHECK(f.service.request(CoreTask::download));
    wait_for([&] { return f.feed.waiting.load(); });
    const auto mid = f.service.view();
    CHECK(mid.busy && mid.cancellable && !mid.can_install && !mid.can_download);
    CHECK(mid.progress > 0.49f && mid.progress < 0.51f && !mid.transfer.empty());
    CHECK(!f.service.request(CoreTask::check) && !f.service.request(CoreTask::install));
    CHECK(f.service.request(CoreTask::cancel));
    view = f.finish(Op::download, Error::cancelled);
    CHECK(view.downloaded.empty() && view.current.empty() && !view.can_install);
    CHECK(view.can_download && !f.feed.waiting);
    CHECK(!f.service.request(CoreTask::install));

    f.feed.hold = false;
    view = f.request(CoreTask::download, Op::download);
    CHECK(view.downloaded == f.feed.first.version && view.current.empty());
    CHECK(f.worker->request_install(view.revision - 1).error == Error::conflict);
    CHECK(!view.can_download && view.can_install && f.feed.downloads == 2);
    CHECK(!f.service.request(CoreTask::download));
    const auto before = f.feed.checks.load();
    f.feed.offline = true;
    view = f.request(CoreTask::install, Op::install);
    CHECK(view.current == f.feed.first.version && view.previous.empty() && view.downloaded.empty());
    CHECK(!view.available && !view.can_install && !view.can_download && !view.can_rollback);
    CHECK(f.feed.checks == before && f.feed.downloads == 2 && test::get(f.first) == f.feed.first.image);
    view = f.request(CoreTask::check, Op::check, Error::transport);
    CHECK(view.current == f.feed.first.version && !view.can_install);
    f.feed.offline = false;
    view = f.request(CoreTask::check, Op::check);
    CHECK(view.current == view.latest && !view.available && !view.can_download);
    CHECK(!f.service.request(CoreTask::download) && !f.service.request(CoreTask::install));
}

void automatic_and_rollback() {
    Fixture f;
    f.seed();
    f.start(false);
    CHECK(f.finish(Op::inspect).current == f.feed.first.version);
    CHECK(!f.feed.checks && !f.feed.downloads);
    f.service.configure(true);
    auto view = f.finish(Op::automatic);
    CHECK(view.current == f.feed.second.version && view.previous == f.feed.first.version);
    CHECK(view.latest == view.current && view.downloaded.empty() && !view.available);
    CHECK(test::get(f.second) == f.feed.second.image);
    f.scheduled();
    CHECK(f.feed.checks == 1 && f.feed.downloads == 1);
    CHECK(!f.service.request(CoreTask::rollback));
    f.service.configure(false);
    CHECK(!f.service.view().automatic && !f.worker->snapshot().next_check);
    CHECK(f.service.view().can_rollback);
    CHECK(f.worker->request_rollback(view.revision).error == Error::conflict);
    view = f.request(CoreTask::rollback, Op::rollback);
    CHECK(view.current == f.feed.first.version && view.previous == f.feed.second.version);
    CHECK(!view.automatic && !f.worker->snapshot().next_check);

    // A fresh service has only the persisted selection. It cannot retain
    // a previous session's server metadata or downloaded package.
    f.start(false);
    view = f.finish(Op::inspect);
    CHECK(view.current == f.feed.first.version && view.previous == f.feed.second.version);
    CHECK(view.can_rollback && view.latest.empty() && view.downloaded.empty());
    CHECK(!view.can_download && !view.can_install && f.feed.checks == 1 && f.feed.downloads == 1);
    f.start(true);
    view = f.finish(Op::automatic);
    CHECK(view.current == f.feed.second.version && view.previous == f.feed.first.version);
    f.scheduled();
    CHECK(f.feed.checks == 2 && f.feed.downloads == 2);
}

void automatic_boundaries() {
    Fixture f;
    f.start(true);
    const auto empty = f.finish(Op::automatic, Error::not_installed);
    CHECK(empty.current.empty() && !empty.can_install && !f.feed.checks && !f.feed.downloads);
    f.scheduled();
    f.service.configure(false);
    f.seed();
    f.feed.hold = true;
    f.service.configure(true);
    wait_for([&] { return f.feed.waiting.load(); });
    CHECK(f.service.view().busy && f.service.view().automatic);
    f.service.configure(false);
    const auto cancelled = f.finish(Op::automatic, Error::cancelled);
    CHECK(cancelled.current == f.feed.first.version && cancelled.previous.empty());
    CHECK(!cancelled.automatic && !f.worker->snapshot().next_check && !cancelled.can_install);
}

void staged_lifetime() {
    Fixture f;
    f.seed();
    f.start(false);
    f.finish(Op::inspect);
    CHECK(f.request(CoreTask::check, Op::check).can_download);
    CHECK(f.request(CoreTask::download, Op::download).can_install);
    const auto count = f.feed.checks.load();
    f.service.stop();
    CHECK(!f.service.request(CoreTask::install));
    f.start(false);
    const auto fresh = f.finish(Op::inspect);
    CHECK(fresh.current == f.feed.first.version && fresh.latest.empty() && fresh.downloaded.empty());
    CHECK(!fresh.can_install && !f.service.request(CoreTask::install));
    CHECK(f.feed.checks == count && f.feed.downloads == 1);
}

void concurrent_changes() {
    for (const bool previous_only : {false, true}) {
        Fixture f;
        f.seed();
        f.start(false);
        f.finish(Op::inspect);
        CHECK(f.request(CoreTask::check, Op::check).can_download);
        CHECK(f.request(CoreTask::download, Op::download).can_install);
        const auto checks = f.feed.checks.load();
        f.feed.offline = true;

        // A second writer changes the selection after the user has seen
        // the download. Even restoring A now leaves a different previous B.
        Storage other(f.box.dir, arch);
        auto live = other.install(f.worker->snapshot().inventory, f.feed.second.version, f.feed.second.image);
        CHECK(live.ok());
        if (previous_only) {
            live = other.rollback(live.value);
            CHECK(live.ok());
        }
        const auto conflict = [&](CoreTask task, Op operation) {
            CHECK(live.value.current && live.value.previous);
            const auto manifest = test::get(f.box.manifest);
            const auto view = f.request(task, operation, Error::conflict);
            CHECK(!view.can_install && !view.can_rollback);
            CHECK(f.feed.checks == checks && f.feed.downloads == 1);
            CHECK(test::get(f.box.manifest) == manifest);
            const auto disk = other.read();
            CHECK(disk.ok() && disk.value == live.value);
            const auto refreshed = f.request(CoreTask::inspect, Op::inspect);
            CHECK(refreshed.current == live.value.current->version);
            CHECK(refreshed.previous == live.value.previous->version && refreshed.can_rollback);
        };
        conflict(CoreTask::install, Op::install);

        // Do not undo the other writer's rollback by swapping the slots
        // again in response to the original, now stale, rollback request.
        f.service.configure(false);
        live = other.rollback(live.value);
        CHECK(live.ok());
        conflict(CoreTask::rollback, Op::rollback);
    }
}

void corruption() {
    Fixture f;
    f.seed();
    f.start(false);
    f.finish(Op::inspect);
    CHECK(f.request(CoreTask::check, Op::check).can_download);
    f.feed.corrupt = true;
    auto view = f.request(CoreTask::download, Op::download, Error::hash_mismatch);
    CHECK(view.current == f.feed.first.version && view.previous.empty());
    CHECK(view.downloaded.empty() && !view.can_install && test::get(f.first) == f.feed.first.image);
    CHECK(!f.service.request(CoreTask::install));

    const auto checks = f.feed.checks.load();
    test::put(f.first, "damaged fixture", TRUNCATE_EXISTING);
    view = f.request(CoreTask::inspect, Op::inspect, Error::corrupt_install);
    CHECK(view.current.empty() && view.previous.empty() && !view.can_rollback);
    CHECK(!f.worker->selected().ok());
    f.start(false);
    view = f.finish(Op::inspect, Error::corrupt_install);
    CHECK(view.current.empty() && !view.can_install && !view.can_download);
    CHECK(f.feed.checks == checks && f.feed.downloads == 1);
}
} // namespace

int main() {
    try {
        manual();
        automatic_and_rollback();
        automatic_boundaries();
        staged_lifetime();
        concurrent_changes();
        corruption();
        return 0;
    } catch (int line) {
        std::cerr << "Core update fixture failed at line " << line << '\n';
    } catch (...) {
        std::cerr << "Unexpected offline core update failure\n";
    }
    return 1;
}
