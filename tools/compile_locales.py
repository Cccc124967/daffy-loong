"""Validate paired UTF-8 dictionaries and emit a read-only catalog for C++."""
import json
import re
import sys
from pathlib import Path
from string import Formatter

ROOT = Path(__file__).resolve().parents[1] / "locales"


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key}")
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]*", key) or not isinstance(value, str) or not value:
            raise ValueError(f"invalid entry {key!r}")
        result[key] = value
    return result


def placeholders(value):
    slots = []
    for _, field, spec, _ in Formatter().parse(value):
        if field is not None:
            slots.append((field or str(len(slots)), spec))
    return sorted(slots)


def compile_catalog():
    entries = {}
    sources = {lang: {p.name: p for p in (ROOT / lang).glob("*.json")} for lang in ("zh-CN", "en-US")}
    zh, en = sources.values()
    if not zh or zh.keys() != en.keys():
        raise ValueError(f"unpaired or missing language files {zh.keys() ^ en.keys()}")
    for name in sorted(zh):
        cn, us = (json.loads(pack[name].read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
                  for pack in (zh, en))
        if cn.keys() != us.keys():
            raise ValueError(f"{name} unpaired keys {cn.keys() ^ us.keys()}")
        for key, value in cn.items():
            if key in entries:
                raise ValueError(f"{name} duplicate key {key}")
            if placeholders(value) != placeholders(us[key]):
                raise ValueError(f"{name} format mismatch for {key}")
            entries[key] = (value, us[key])
    return "".join("{" + ", ".join(json.dumps(s, ensure_ascii=False) for s in (key, *entries[key])) + "},\n"
                   for key in sorted(entries))


if __name__ == "__main__":
    data = compile_catalog()
    out = Path(sys.argv[1])
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists() or out.read_bytes() != data.encode():
        out.write_bytes(data.encode())
