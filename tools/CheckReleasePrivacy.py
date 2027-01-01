"""Offline pre-publication checks. Never open the working tree's local profiles."""
import argparse
import base64
import binascii
from hashlib import sha256
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
BLOCKED = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\..*)?|\.ssh|\.git|build|out|release|sdk|jmn-generated|"
    r"jmn[_-](?:public|sdk).*|node_modules|profiles?|subscriptions?|credentials?|cache|"
    r"logs?|id_(?:rsa|ed25519)|CMakeCache\.txt|route_debug\.txt)(?:/|$)|"
    r"\.(?:ya?ml|ini|bin)(?:\.|$)|"
    r"\.(?:conf|cfg|env|log|bak|cache|db|sqlite3?|dat|dmp|pem|key|p12|pfx|"
    r"exe|dll|lib|a|dylib|so|obj|pdb|jmn\.h|zip|tar|gz|tgz|7z|rar)$")
URL = re.compile(r"(?i)(https?|ssr?|trojan|vmess|vless|hysteria2?|hy2|tuic|anytls|"
                 r"wireguard|socks[45]?|snell)://([^\s\x00-\x20\x7f\\\"'<>()\x60]{4,})")
FEED = re.compile(r"(?i)/(?:subscribe|subscription|sub|feeds?)(?:[/?.#]|$)|"
                  r"[?&](?:token|key|secret|auth|password|api[_-]?key|access[_-]?token|url)=.|"
                  r"/(?:[a-f0-9]{24,}|(?=[\w-]*\d)[a-z0-9]{28,})(?:$|[/?#])")
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    r"\b(?:gh[pousr]_[\w]{30,}|github_pat_[\w]{50,}|sk-[\w-]{30,}|AKIA[A-Z0-9]{16})|"
    r"(?i:\b(?:bearer|authorization:[ \t]*basic)[ \t]+[a-z0-9+/_.=-]{8,}|"
    r"\b(?:password|passwd|secret|token|private[_-]?key|api[_-]?key|access[_-]?token|uuid)"
    r"(?:[\"']|[ \t]*)[:=][ \t]*(?:[\"'][a-z0-9_+./@%!=-][^\"'\\\r\n]{4,}[\"']|"
    r"[a-z0-9_+/=-]{8,}(?=[\s,}\]]|\\n|$)))")
ENCODED = re.compile(r"[A-Za-z0-9+_/-]{24,}={0,2}")

# Only the exact matching literals in reviewed, synthetic test vectors are exempt.
# Changes to surrounding comments or test labels need no update. New hits fail.
FIXTURES = {
    "core/tests/conflict_proxy.cpp": "643846a4519932db11f8a9ea",
    "core/tests/http.cpp": "1c15bb87f9e2e03857907f9c",
    "core/tests/manager.cpp": "0272cedfeaaf3610f328e2ce",
    "core/tests/trace_core.cpp": "864d3204418a33478c780119",
    "core/tests/update_url.cpp": "ba0fa79678f695645ab79ce9",
    "mcp/tests/catalog.test.mjs": "282435582fad14a1a1dbed69",
    "strict/tests/hotspot.cpp": "c9dff8eecb08021259adb7c4",
    "strict/tests/profile.cpp": "e0ff4ef58c185ef2d97e8175",
    "tests/core_logs.cpp": "e083aace0bf89f05e2c26f4c",
    "tests/desktop_core.cpp": "d044c9b0334ba4073a6680c9",
    "tests/feed_fetch.cpp": "38c0ddafac4b380cf358dffd",
    "tests/feed_parse.cpp": "ff8f2f3a8edf644fb73cbf05",
    "tests/feeds.cpp": "b0e052de0e8f710428194311",
    "tests/logs.cpp": "f0564f682c573c469463705d",
    "tests/protected_yaml.cpp": "806af9f9287493cd5f63902a",
    "tests/route_nodes.cpp": "45d3b91fefbd2718186ae641",
    "tests/wire_graph.cpp": "b66ec5e35cf0a24964cc4123",
    "tests/yaml_import.cpp": "cdd8090b3e38b23ee5f79ed2",
    "tests/yaml_preservation.cpp": "eb83847d1401337f309cbc99",
}


def markers(text, encoded=False):
    text = text.replace(r"\/", "/").replace(r'\"', '"').replace(r"\n", " ")
    for m in URL.finditer(text):
        value = unquote(m[2])
        if m[1].lower() == "https" and re.fullmatch(
                r"github\.com/[\w.-]+/[\w.-]+/(?:commit|tree)/[a-f0-9]{40}", value):
            continue
        if m[1].lower() not in ("http", "https") or "@" in value.split("/", 1)[0] or FEED.search(value):
            yield text.count("\n", 0, m.start()) + 1, "node/subscription URL", m[0]
    for m in SECRET.finditer(text):
        yield text.count("\n", 0, m.start()) + 1, "credential", m[0]
    if not encoded:
        for m in ENCODED.finditer(text):
            try:
                decoded = base64.urlsafe_b64decode(m[0] + "===").decode()
            except (ValueError, binascii.Error):
                continue
            if next(markers(decoded, True), None):
                yield text.count("\n", 0, m.start()) + 1, "encoded credentials", m[0]


def fingerprint(hits):
    return sha256(b"\0".join(value.encode() for _, _, value in hits)).hexdigest()[:24]


def findings(name, text):
    hits = list(markers(text))
    if name.startswith("locales/"):
        hits = [hit for hit in hits if not re.fullmatch(r'(?:secret|password)": "Password"', hit[2])]
    if hits and FIXTURES.get(name) != fingerprint(hits):
        for line, kind, _ in hits:
            yield f"{name}:{line} {kind}"


def index_blobs():
    # Read the exact staged bytes (including unchanged tracked files), not local
    # files, untracked data or smudge filters. Refuse links and unresolved merges.
    listing = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=ROOT)
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as cat:
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            meta, path = entry.split(b"\t", 1)
            mode, oid, stage = meta.split()
            if mode not in (b"100644", b"100755") or stage != b"0":
                raise ValueError("Unsupported index entry")
            cat.stdin.write(oid + b"\n")
            cat.stdin.flush()
            header = cat.stdout.readline().split()
            if header[:2] != [oid, b"blob"]:
                raise ValueError("Missing Git object")
            raw = cat.stdout.read(int(header[2]))
            if cat.stdout.read(1) != b"\n":
                raise ValueError("Short Git object")
            yield path.decode(), raw
        cat.stdin.close()
        if cat.wait():
            raise ValueError("Cannot read index")


def inspect_index():
    count = 0
    for name, raw in index_blobs():
        count += 1
        if BLOCKED.search(name) or (name.lower().endswith(".json") and not name.startswith("locales/")):
            yield f"entry {count}: forbidden file type or directory"
        elif name.lower().endswith((".ico", ".png", ".mp4")):
            if not ((name == "assets/app.ico" and raw.startswith(b"\0\0\1\0")) or
                    (name.startswith(("assets/", "tools/astra_demo/art/")) and
                     name.endswith(".png") and raw.startswith(b"\x89PNG\r\n\x1a\n")) or
                    (name.startswith("assets/daffy-loong/") and name.endswith(".mp4") and
                     raw[4:8] == b"ftyp")):
                yield f"entry {count}: unexpected media"
        else:
            if b"\0" in raw:
                yield f"entry {count}: unexpected binary"
            else:
                yield from findings(name, raw.decode("utf-8-sig"))
    if not count:
        raise ValueError("Empty index")


PAYLOAD = {
    "daffy-loong.exe", "daffy-probe.exe", "daffy-loong-tun-service.exe", "fc-strict-unlock.exe",
    "msvcp140.dll", "msvcp140_atomic_wait.dll", "vcruntime140.dll", "vcruntime140_1.dll",
    "mcp/server.mjs", "mcp/catalog.mjs", "mcp/rpc.mjs", "mcp/pipe.mjs",
    "mcp/demo.mjs", "mcp/board-demo.mjs",
}


def check_path(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Link in payload")


def inspect_payload(root):
    # Only inspect the deliberately isolated payload, never the entire build.
    for folder in (root, root / "mcp"):
        check_path(folder)
        expected = {p.split("/", 1)[0] for p in PAYLOAD} if folder == root else {
            p[4:] for p in PAYLOAD if p.startswith("mcp/")}
        if {item.name for item in folder.iterdir()} != expected:
            yield "payload: unexpected or missing files"
            return
    for name in sorted(PAYLOAD):
        path = root / name
        check_path(path)
        raw = path.read_bytes()
        if not raw:
            yield f"{name}: empty file"
        elif name.endswith(".mjs"):
            yield from findings(name, raw.decode("utf-8-sig"))
        else:
            # PE strings can be either narrow or wide. Avoid joining distinct
            # literals in .rdata, which often contain individual protocol names.
            for pattern in (rb"[ -~]{8,}", rb"(?:[ -~]\x00){8,}"):
                for m in re.finditer(pattern, raw):
                    literal = m[0].replace(b"\0", b"").decode("ascii")
                    # Exact libcurl diagnostic, not an Authorization header.
                    if literal == "Bearer " "authentication problem, ignoring.":
                        continue
                    hit = next(markers(literal), None)
                    if hit:
                        yield f"{name}: embedded {hit[1]} at byte {m.start()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, help="Isolated, unpacked Windows setup input")
    args = parser.parse_args()
    try:
        issues = list(inspect_index())
        if args.payload:
            issues.extend(inspect_payload(args.payload))
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("STOP: privacy check incomplete. Verify Git index and input format.")
    if issues:
        print("\n".join(issues[:30]), file=sys.stderr)
        sys.exit(f"STOP: review {len(issues)} privacy findings before publishing.")
    print("PASS Git index privacy scan" + (" and 14-file Windows payload" if args.payload else ""))


if __name__ == "__main__":
    main()
