#include "profile_watch.h"
#include <chrono>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
namespace fs = std::filesystem;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Sandbox {
    fs::path root, folder, config, staged;
    Sandbox() {
        const auto temp = fs::canonical(fs::temp_directory_path());
        std::random_device rng;
        root = temp / ("daffy-watch-" + std::to_string(rng()) + "-" + std::to_string(rng()));
        folder = root / "profiles";
        config = folder / "config.yaml";
        staged = root / "replacement.tmp";
        require(fs::create_directory(root), "Could not reserve a test directory");
    }
    ~Sandbox() {
        std::error_code ignored;
        for (const auto* path : {&config, &staged, &folder, &root}) fs::remove(*path, ignored);
    }
};

void write(const fs::path& path, const char* yaml) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file << yaml << '\n';
    file.close();
    require(file.good(), "Failed to write test configuration");
}

// The watcher signals possible changes to the directory. Only a fresh read
// determines whether the watched document actually changed.
void expect_scan(fc::ProfileWatch& watch, const Sandbox& files, const char* expected, const char* action) {
    const auto end = Clock::now() + 5s;
    do {
        if (watch.check(files.folder)) {
            if (!expected) require(!fs::exists(files.config), "File still exists after deletion");
            else {
                std::ifstream file(files.config, std::ios::binary);
                std::string line;
                require(std::getline(file, line) && line == expected, "Unexpected configuration after change");
            }
            std::cout << "PASS " << action << '\n';
            return;
        }
        std::this_thread::sleep_for(20ms);
    } while (Clock::now() < end);
    throw std::runtime_error(std::string("No periodic scan for ") + action);
}
} // namespace

int main() try {
    Sandbox files;
    require(fs::create_directory(files.folder), "Could not create profiles directory");
    // Keep the replacement on the same volume for an atomic rename.
    write(files.staged, "mode: direct");
    fc::ProfileWatch watch;
    require(watch.check(files.folder), "Missing initial directory scan");
    require(!watch.check(files.folder), "Repeated scan before the next interval");

    write(files.config, "mode: rule");
    expect_scan(watch, files, "mode: rule", "create");
    write(files.config, "mode: global");
    expect_scan(watch, files, "mode: global", "edit");
    fs::rename(files.staged, files.config);
    expect_scan(watch, files, "mode: direct", "rename over existing file");
    require(fs::remove(files.config), "Could not remove test configuration");
    expect_scan(watch, files, nullptr, "delete");
    require(watch.check({}), "Missing detach scan");
    require(watch.check(files.folder), "Missing immediate scan when switching back");
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
