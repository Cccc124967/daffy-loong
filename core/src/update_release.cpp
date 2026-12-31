#include "update_detail.h"
#include "readback.h"

#include <array>
#include <charconv>

namespace fc::core::update {
namespace {
using Version = std::array<std::uint32_t, 3>;
using namespace std::chrono_literals;
constexpr std::string_view releases = "https://api.github.com/repos/MetaCubeX/mihomo/releases/";
constexpr std::string_view download = "https://github.com/MetaCubeX/mihomo/releases/download/";
constexpr std::size_t max_metadata = 2 * 1024 * 1024;

bool parse_version(std::string_view text, Version& out) noexcept {
    if (text.size() < 6 || text.size() > 33 || text.front() != 'v') return false;
    text.remove_prefix(1);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto length = text.find('.');
        if ((length == text.npos) != (i == 2)) return false;
        const auto part = text.substr(0, length);
        if (part.empty() || (part.size() > 1 && part.front() == '0')) return false;
        const auto end = part.data() + part.size();
        const auto [pos, ec] = std::from_chars(part.data(), end, out[i]);
        if (ec != std::errc{} || pos != end) return false;
        if (length != text.npos) text.remove_prefix(length + 1);
    }
    return true;
}

struct Candidate {
    Release release;
    bool found = false;
    Status status;

    Candidate(std::string_view tag, std::string_view arch) {
        const std::string stem = "mihomo-windows-" + std::string(arch);
        release.version = tag;
        release.name = stem + "-" + release.version + ".zip";
        release.filename = stem + ".exe";
        release.url = std::string(download) + release.version + "/" + release.name;
    }

    void inspect(yyjson_val* asset) {
        using readback::string;
        if (string(yyjson_obj_get(asset, "name")) != release.name) return;
        if (found) { status = {Error::invalid_release}; return; }
        found = true;
        if (string(yyjson_obj_get(asset, "state")) != "uploaded" ||
            string(yyjson_obj_get(asset, "browser_download_url")) != release.url) {
            status = {Error::invalid_release};
            return;
        }
        const auto size = yyjson_obj_get(asset, "size");
        const auto bytes = yyjson_get_uint(size);
        if (!yyjson_is_uint(size) || !bytes) { status = {Error::invalid_release}; return; }
        if (bytes > max_archive) { status = {Error::too_large}; return; }
        const auto hash = string(yyjson_obj_get(asset, "digest"));
        if (!hash.starts_with("sha256:") || !valid_sha256(hash.substr(7))) {
            status = {Error::missing_digest};
            return;
        }
        release.digest = hash.substr(7);
        release.size = static_cast<std::size_t>(bytes);
    }
};

struct Candidates {
    Candidate preferred;
    std::optional<Candidate> fallback;
    Candidates(std::string_view tag, Architecture arch)
        : preferred(tag, arch == Architecture::amd64 ? "amd64-v1" : "arm64") {
        if (arch == Architecture::amd64) fallback.emplace(tag, "amd64-compatible");
    }

    bool scan(yyjson_val* assets) {
        if (!yyjson_is_arr(assets) || yyjson_arr_size(assets) > 500) return false;
        std::size_t index, count;
        yyjson_val* asset;
        yyjson_arr_foreach(assets, index, count, asset) {
            if (!readback::object(asset)) return false;
            preferred.inspect(asset);
            if (fallback) fallback->inspect(asset);
        }
        return true;
    }

    Result<Release> choose() const {
        const auto& asset = !preferred.found && fallback ? *fallback : preferred;
        if (!asset.found) return {{Error::no_asset}};
        if (!asset.status.ok()) return {asset.status};
        return {{}, asset.release};
    }
};
} // namespace

bool valid_version(std::string_view text) noexcept {
    Version version{};
    return parse_version(text, version);
}

int compare_versions(std::string_view a, std::string_view b) noexcept {
    Version first{}, second{};
    if (!parse_version(a, first) || !parse_version(b, second)) return 0;
    return first < second ? -1 : first > second ? 1 : 0;
}

Result<Release> latest_release(Source& source, const Options& options, const Cancelled& cancelled) {
    using Clock = std::chrono::steady_clock;
    const auto end = Clock::now() + options.metadata_timeout;
    auto get = [&](const std::string& url) -> Result<std::string> {
        if (cancelled()) return {{Error::cancelled}};
        const auto budget = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now());
        if (budget <= 0ms) return {{Error::timeout}};
        auto reply = source.get(url, max_metadata, budget, cancelled, [](std::uint64_t) {});
        if (cancelled()) return {{Error::cancelled}};
        if (!reply.ok()) return {reply.status};
        if (Clock::now() >= end) return {{Error::timeout}};
        if (reply.value.size() > max_metadata) return {{Error::too_large}};
        return reply;
    };
    auto metadata = get(std::string(releases) + "latest");
    if (!metadata.ok()) return {metadata.status};
    const readback::Document doc(yyjson_read(metadata.value.data(), metadata.value.size(), 0), yyjson_doc_free);
    auto* root = yyjson_doc_get_root(doc.get());
    if (!readback::object(root) || !readback::flag(root, "draft", false) ||
        !readback::flag(root, "prerelease", false)) return {{Error::invalid_release}};
    const auto tag = readback::string(yyjson_obj_get(root, "tag_name"));
    if (!valid_version(tag)) return {{Error::invalid_release}};
    Candidates candidates(tag, options.architecture);
    auto* assets = yyjson_obj_get(root, "assets");
    if (!candidates.scan(assets)) return {{Error::invalid_release}};
    if (yyjson_arr_size(assets) != 100) return candidates.choose();

    // Windows assets can occur after the first hundred files. If the embedded
    // list is truncated, enumerate a bounded number of pages by numeric release ID.
    const auto id = yyjson_obj_get(root, "id");
    if (!yyjson_is_uint(id) || !yyjson_get_uint(id)) return {{Error::invalid_release}};
    const auto prefix = std::string(releases) + std::to_string(yyjson_get_uint(id)) + "/assets?per_page=100&page=";
    Candidates pages(tag, options.architecture);
    for (unsigned i = 1; i <= 5; ++i) {
        auto response = get(prefix + std::to_string(i));
        if (!response.ok()) return {response.status};
        const readback::Document page(yyjson_read(response.value.data(), response.value.size(), 0), yyjson_doc_free);
        auto* array = yyjson_doc_get_root(page.get());
        if (yyjson_arr_size(array) > 100 || !pages.scan(array)) return {{Error::invalid_release}};
        if (yyjson_arr_size(array) < 100) {
            const auto unchanged = [](const Candidate& embedded, const Candidate& full) {
                return !embedded.found || (embedded.status.ok() && full.found && full.status.ok() &&
                                           embedded.release == full.release);
            };
            if (!unchanged(candidates.preferred, pages.preferred) ||
                (candidates.fallback && !unchanged(*candidates.fallback, *pages.fallback)))
                return {{Error::invalid_release}};
            return pages.choose();
        }
    }
    return {{Error::too_large}};
}

} // namespace fc::core::update
