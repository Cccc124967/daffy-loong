"""Check the real page bindings without starting the desktop or its services."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile


def check_bindings(header):
    # A cold mount sets every input. Subsequent updates use the compiler's
    # dependency masks, so a static screenshot alone misses stale palettes.
    failures = []
    for view in ("Dashboard", "PageStack", "AppPages", "ConfigRoute", "LogRoute", "PreferencesPage"):
        start = header.index(f"\nstruct {view} {{\n")
        start = header.index("static constexpr std::uint64_t __jmn_bit_child_", start)
        block = header[start:header.index("\n\n", start)]
        masks = dict(re.findall(r"__jmn_affects_(\w+) = (\d+)ULL;", block))
        for field in ("dark", "theme", "font_scale", "daffy_background"):
            # Include keyed children, e.g. the log page's reset generation.
            bindings = re.findall(
                rf"__jmn_bit_(child_\d+|for_\d+_sync)_{field} = 1ULL << (\d+);", block)
            if not bindings or field not in masks:
                failures.append(f"{view}: missing {field} bindings, check the jmnc output format")
            for child, bit in bindings:
                if not int(masks.get(field, 0)) & (1 << int(bit)):
                    failures.append(f"{view}: {field} changes skip {child}")
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=".") as folder:
        output = Path(folder) / "pages.h"
        subprocess.run([sys.argv[1], sys.argv[2], "--application", "--short-runtime-paths",
                        "-o", str(output)], check=True)
        check_bindings(output.read_text(encoding="utf-8-sig"))
