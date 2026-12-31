#pragma once
#include <fc/core_update.h>

namespace fc::core::update {
inline constexpr std::size_t max_archive = 64 * 1024 * 1024;
inline constexpr std::size_t max_image = 128 * 1024 * 1024;

bool valid_version(std::string_view version) noexcept;
int compare_versions(std::string_view a, std::string_view b) noexcept; // valid versions only
bool valid_sha256(std::string_view hex) noexcept;
Result<std::string> sha256(std::string_view bytes);
Status validate_image(std::string_view image, Architecture arch);
Status validate_desktop_image(std::string_view image);
Result<std::string> extract_image(std::string_view zip, std::string_view expected_filename, Architecture arch);

struct Release {
    std::string version, name, filename, url, digest;
    std::size_t size = 0;
    bool operator==(const Release&) const = default;
};
Result<Release> latest_release(Source&, const Options&, const Cancelled&);

class Storage final {
    std::wstring directory_;
    Architecture arch_;
public:
    Storage(std::wstring directory, Architecture arch);
    Result<Inventory> read() const;
    Result<Inventory> install(const Inventory& expected, std::string_view version, std::string_view image) const;
    Result<Inventory> rollback(const Inventory& expected) const;
};

} // namespace fc::core::update
