#!/bin/sh
# Install fixed, unprivileged files. No launchd, setuid or sudoers changes.
set -eu
test "$#" = 2 || { echo 'usage: sh install_core.sh /path/to/mihomo /path/to/daffy-core-guard' >&2; exit 2; }
digest=99e1faf1a7500a71e2dcde2c5a97877d19ec7a01d98f46528c9d8763ca73ffe2
test "$(shasum -a 256 "$1" | cut -d' ' -f1)" = "$digest"
dir='/Library/Application Support/daffy-loong'
test ! -L "$dir"
sudo -n /usr/bin/install -d -m 755 -o root -g wheel "$dir"
sudo -n /usr/bin/install -m 755 -o root -g wheel "$1" "$dir/mihomo"
sudo -n /usr/bin/install -m 755 -o root -g wheel "$2" "$dir/daffy-core-guard"
test "$(shasum -a 256 "$dir/mihomo" | cut -d' ' -f1)" = "$digest"
