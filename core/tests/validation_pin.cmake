file(SHA256 "${FIXTURE}" digest)
file(WRITE "${OUTPUT}"
    "inline constexpr wchar_t fixture_path[] = LR\"(${FIXTURE})\";\n"
    "inline constexpr char fixture_sha256[] = \"${digest}\";\n")
