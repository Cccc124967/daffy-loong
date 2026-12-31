#include "update_sandbox.h"
#include "update_pin.h"
#include <barrier>
#include <iostream>
#include <thread>

namespace {
using namespace fc::core::update;
constexpr auto arch = Architecture::amd64;
#define CHECK(condition) do { if (!(condition)) throw __LINE__; } while (false)

using namespace fc::core::update::test;

void lifecycle() {
    Sandbox box;
    const Storage store(box.dir, arch);
    const auto a = test::fake_pe(arch) + "a";
    const auto b = test::fake_pe(arch) + "b";
    const auto c = test::fake_pe(arch) + "c";
    const auto first_path = box.binary(L"v1.0.0", a);
    const auto second_path = box.binary(L"v1.2.0", b);
    const auto third_path = box.binary(L"v1.10.0", c);
    const auto empty = store.read();
    CHECK(empty.ok() && empty.value == Inventory{});
    CHECK(store.rollback({}).status.error == Error::not_installed);
    CHECK(!store.install({}, "../v1.0.0", a).ok());
    CHECK(!store.install({}, "v1.0.0", "not an image").ok());
    CHECK(!store.install({}, "v1.0.0", test::fake_pe(Architecture::arm64)).ok());
    CHECK(store.read().ok());

    const auto first = store.install({}, "v1.0.0", a);
    CHECK(first.ok() && first.value.current && !first.value.previous);
    CHECK(first.value.current->path == first_path && get(first_path) == a);
    CHECK(store.rollback(first.value).status.error == Error::no_previous);
    const auto original = get(box.manifest);
    const auto same = store.install(first.value, "v1.0.0", a);
    CHECK(same.ok() && same.value == first.value && get(box.manifest) == original);
    CHECK(store.install(first.value, "v1.0.0", b).status.error == Error::conflict);
    CHECK(store.install(first.value, "v0.9.9", b).status.error == Error::downgrade);
    CHECK(store.install({}, "v1.2.0", b).status.error == Error::conflict);
    CHECK(Storage(box.dir, Architecture::arm64).read().status.error == Error::wrong_architecture);
    {
        // Deny replacement of the old manifest even after staging the image.
        File pinned(box.manifest, GENERIC_READ, OPEN_EXISTING);
        CHECK(!store.install(first.value, "v1.2.0", b).ok());
        CHECK(get(box.manifest) == original && get(first_path) == a);
        CHECK(GetFileAttributesW(second_path.c_str()) == INVALID_FILE_ATTRIBUTES);
    }
    File pinned(first_path, GENERIC_READ, OPEN_EXISTING);
    CHECK(verify_file(pinned.handle, first.value.current->sha256).ok());
    CHECK(verify_file(pinned.handle, sha256(b).value).error == Error::hash_mismatch);
    CHECK(verify_file(pinned.handle, "bad").error == Error::hash_mismatch);
    const auto second = store.install(first.value, "v1.2.0", b);
    CHECK(second.ok() && second.value.previous == first.value.current);
    CHECK(second.value.current && second.value.current->path == second_path);
    const auto reloaded = Storage(box.dir, arch).read();
    CHECK(reloaded.ok() && reloaded.value == second.value);
    CHECK(store.rollback(first.value).status.error == Error::conflict);
    const auto back = store.rollback(second.value);
    CHECK(back.ok() && back.value.current == first.value.current);
    CHECK(back.value.previous == second.value.current);
    const auto again = store.install(back.value, "v1.2.0", b);
    CHECK(again.ok() && again.value == second.value);
    const auto third = store.install(again.value, "v1.10.0", c);
    CHECK(third.ok() && third.value.previous == second.value.current);
    CHECK(get(first_path) == a && get(second_path) == b && get(third_path) == c);
}

void reject_foreign_and_tampered() {
    const auto a = test::fake_pe(arch);
    const auto b = a + "new";
    {
        Sandbox box;
        auto other = box.file(L"unmanaged.txt");
        put(other, "foreign");
        CHECK(Storage(box.dir, arch).install({}, "v1.0.0", a).status.error == Error::conflict);
        CHECK(get(other) == "foreign");
        CHECK(Storage(box.dir + L"\\..\\x", arch).read().status.error == Error::invalid_path);
        CHECK(Storage(L".\\local", arch).read().status.error == Error::invalid_path);
        CHECK(Storage(box.dir + L":stream", arch).read().status.error == Error::invalid_path);
    }
    Sandbox box;
    Storage store(box.dir, arch);
    const auto installed = box.binary(L"v1.0.0", a);
    const auto next = box.binary(L"v2.0.0", b);
    const auto first = store.install({}, "v1.0.0", a);
    CHECK(first.ok());
    const auto original = get(box.manifest);
    put(next, "collision");
    CHECK(!store.install(first.value, "v2.0.0", b).ok());
    CHECK(get(next) == "collision" && get(box.manifest) == original);
    put(next, b, TRUNCATE_EXISTING);
    const auto second = store.install(first.value, "v2.0.0", b);
    CHECK(second.ok());
    const auto good = get(box.manifest);
    put(installed, a + "tamper", TRUNCATE_EXISTING);
    CHECK(!store.read().ok() && !store.rollback(second.value).ok());
    CHECK(get(box.manifest) == good && get(next) == b);
    put(installed, a, TRUNCATE_EXISTING);
    put(next, "corrupt", TRUNCATE_EXISTING);
    CHECK(!store.read().ok());
    put(next, b, TRUNCATE_EXISTING);
    put(box.manifest, good + "trailing", TRUNCATE_EXISTING);
    CHECK(!store.read().ok() && !store.install(second.value, "v3.0.0", b).ok());
    CHECK(get(box.manifest) == good + "trailing");
    put(box.manifest, good, TRUNCATE_EXISTING);
    const auto alias = box.file(L"alias.bin");
    if (CreateHardLinkW(alias.c_str(), installed.c_str(), nullptr)) {
        CHECK(!store.read().ok());
        CHECK(DeleteFileW(alias.c_str()));
    }
    CHECK(store.read().ok());
}

void reject_inconsistent_records() {
    Sandbox box;
    const Storage store(box.dir, arch);
    const auto wrong = test::fake_pe(Architecture::arm64);
    const auto path = box.binary(L"v1.2.3", wrong);
    put(path, wrong);
    const auto hash = sha256(wrong);
    CHECK(hash.ok());
    // A checksum protects against accidents. It cannot vouch for the
    // spelling of fields or for the architecture of an executable.
    const auto write_record = [&](const std::string& version, DWORD disposition) {
        const auto payload = "FuckingClash-Mihomo-Store/1\namd64\n" + version +
                             " " + hash.value + "\n-\n";
        const auto checksum = sha256(payload);
        CHECK(checksum.ok());
        put(box.manifest, payload + checksum.value + "\n", disposition);
    };
    write_record("v1.2.3:stream", CREATE_NEW);
    CHECK(store.read().status.error == Error::corrupt_install);
    write_record("v1.2.3", TRUNCATE_EXISTING);
    CHECK(store.read().status.error == Error::wrong_architecture);
    CHECK(get(path) == wrong);
}

void concurrent_writers() {
    Sandbox box;
    const auto image = test::fake_pe(arch);
    const auto one = box.binary(L"v1.0.0", image);
    const auto two = box.binary(L"v2.0.0", image);
    std::barrier gate(2);
    Result<Inventory> left;
    std::jthread worker([&] {
        gate.arrive_and_wait();
        left = Storage(box.dir, arch).install({}, "v1.0.0", image);
    });
    gate.arrive_and_wait();
    const auto right = Storage(box.dir, arch).install({}, "v2.0.0", image);
    worker.join();
    CHECK(left.ok() != right.ok());
    const auto& failed = left.ok() ? right : left;
    CHECK(failed.status.error == Error::busy || failed.status.error == Error::conflict);
    const auto read = Storage(box.dir, arch).read();
    CHECK(read.ok() && read.value == (left.ok() ? left : right).value);
    CHECK(read.value.current && read.value.current->path == (left.ok() ? one : two));
    CHECK(GetFileAttributesW((left.ok() ? two : one).c_str()) == INVALID_FILE_ATTRIBUTES);
}
} // namespace

int main() {
    try {
        lifecycle();
        reject_foreign_and_tampered();
        reject_inconsistent_records();
        concurrent_writers();
    } catch (int line) {
        std::cerr << "Offline storage check failed on line " << line << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Unexpected offline storage failure\n";
        return 1;
    }
    std::cout << "Offline storage checks passed\n";
    return 0;
}
