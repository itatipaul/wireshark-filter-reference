#!/usr/bin/env python3
"""Static and optional tshark-backed checks for the filter catalog."""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LUA = ROOT / "filter_reference_menu.lua"
README = ROOT / "README.md"


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-tshark", action="store_true")
    args = parser.parse_args()

    text = LUA.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")
    entries = re.findall(r'''\{ cat="([^"]+)", code=(?:"([^"]+)"|'([^']+)')''', text)
    entries = [(category, double or single) for category, double, single in entries]
    if len(entries) != 93:
        fail(f"expected 93 filter entries, found {len(entries)}")
    if len({category for category, _ in entries}) != 13:
        fail("the catalog category count is not 13")
    if "gui_edit_dialog" in text:
        fail("undocumented gui_edit_dialog reference remains")
    if "udp.checksum_bad" in text:
        fail("obsolete udp.checksum_bad reference remains")
    if "Search filters" not in text:
        fail("search menu is missing")
    if "93 filters organised into 13 categories" not in readme:
        fail("README catalog count is out of sync")

    tshark = shutil.which("tshark")
    if not tshark:
        if args.require_tshark:
            fail("tshark is required but was not found")
        print("WARN: tshark not found; static checks passed")
        return 0

    result = subprocess.run([tshark, "-G", "fields"], capture_output=True, text=True)
    if result.returncode != 0:
        fail(f"tshark -G fields failed: {result.stderr.strip()}")
    fields = set()
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1]:
            fields.add(parts[1])

    # Check field identifiers used in display-filter entries. Protocol names
    # are included in the field list by tshark; placeholders are excluded.
    missing = set()
    for _, code in entries:
        for field in re.findall(r'(?<![A-Za-z0-9_.-])([a-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)', code):
            if field in {"and", "or", "not", "contains", "matches", "eq"}:
                continue
            if "X.X.X.X" in code or "XX:XX" in code or "example.com" in code:
                continue
            if field not in fields:
                missing.add(field)
    if missing:
        fail("fields missing from installed tshark: " + ", ".join(sorted(missing)))
    print(f"OK: checked {len(entries)} catalog entries against {tshark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
