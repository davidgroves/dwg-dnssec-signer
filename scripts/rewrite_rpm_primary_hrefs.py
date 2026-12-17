#!/usr/bin/env python3
"""Rewrite createrepo primary.xml.gz location hrefs to absolute Release URLs
and refresh sha256 / size fields in repomd.xml for the primary data entry.
"""
from __future__ import annotations

import gzip
import hashlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <repodata-dir> <release-base-url>", file=sys.stderr)
        return 2
    meta = Path(sys.argv[1])
    release_base = sys.argv[2].rstrip("/")

    primary = meta / "primary.xml.gz"
    if not primary.exists():
        cands = sorted(meta.glob("*primary*.xml.gz"))
        if not cands:
            print("no primary.xml.gz found; skip", file=sys.stderr)
            return 0
        primary = cands[0]

    data = gzip.decompress(primary.read_bytes()).decode()

    def repl(match: re.Match[str]) -> str:
        href = match.group(1)
        if href.startswith("http://") or href.startswith("https://"):
            return match.group(0)
        return f'href="{release_base}/{href}"'

    data2, n = re.subn(r'href="([^"]+)"', repl, data)
    if n == 0:
        print("no hrefs rewritten", file=sys.stderr)
        return 0
    out = gzip.compress(data2.encode(), mtime=0)
    primary.write_bytes(out)

    raw = primary.read_bytes()
    open_raw = gzip.decompress(raw)
    checksum = hashlib.sha256(raw).hexdigest()
    open_checksum = hashlib.sha256(open_raw).hexdigest()
    size = str(len(raw))
    open_size = str(len(open_raw))

    repomd = meta / "repomd.xml"
    ns = {"r": "http://linux.duke.edu/metadata/repo"}
    ET.register_namespace("", ns["r"])
    tree = ET.parse(repomd)
    root = tree.getroot()
    for data_el in root.findall("r:data", ns):
        if data_el.get("type") != "primary":
            continue
        for tag, val, is_sum in (
            ("r:checksum", checksum, True),
            ("r:open-checksum", open_checksum, True),
            ("r:size", size, False),
            ("r:open-size", open_size, False),
        ):
            el = data_el.find(tag, ns)
            if el is None:
                continue
            if is_sum:
                el.set("type", "sha256")
            el.text = val
    tree.write(repomd, encoding="utf-8", xml_declaration=True)
    print(f"rewrote {n} href(s) in {primary.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
