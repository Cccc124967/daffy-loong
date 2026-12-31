#pragma once
#ifdef __APPLE__
#include <string>
#include <string_view>

namespace fc::mac_protection {
// Separate magic bytes identify development and Keychain key stores. Never
// reinterpret an existing file under a different key policy.
std::string seal(std::string_view data);
std::string open(std::string_view sealed);
std::string encode(std::string_view data);
std::string decode(std::string_view encoded);
} // namespace fc::mac_protection
#endif
