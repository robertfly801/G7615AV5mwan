#!/usr/bin/env python3
"""Blocking product gate (audit F5): defconfig survival + manifest + size.

Modes (combine as needed):
  --config zwrt/.config      every expected package still =y after defconfig
  --manifest <file.manifest> every expected package present by name
  --image <sysupgrade.bin>   size within (10 MB, 185 MiB UBI layout limit)

Expected set: scripts/ci/expected-packages.txt (cross-checked against
build.yml by check_gates.py). A package whose manifest name legitimately
differs must carry an explicit '# manifest-exempt: <name> <reason>' line
in that file; exemptions apply to the manifest check only, never to the
defconfig check. Manifest versions are recorded in the artifact manifest
itself; pinning expected versions needs a reviewed baseline manifest and
is intentionally not invented here.
"""
import argparse
import re
import sys
from pathlib import Path

MAX_IMAGE = 185 * 1024 * 1024  # 185 MiB UBI layout limit (audit F5)
MIN_IMAGE = 10_000_000


def load_expected(path):
    expected, exempt = [], {}
    for ln in Path(path).read_text().splitlines():
        s = ln.strip()
        m = re.match(r"#\s*manifest-exempt:\s*(\S+)\s+(.+)$", s)
        if m:
            exempt[m.group(1)] = m.group(2)
        elif s and not s.startswith("#"):
            expected.append(s)
    return expected, exempt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", default="scripts/ci/expected-packages.txt")
    ap.add_argument("--config")
    ap.add_argument("--manifest")
    ap.add_argument("--image")
    args = ap.parse_args()
    if not (args.config or args.manifest or args.image):
        ap.error("nothing to check")
    expected, exempt = load_expected(args.expected)
    if not expected:
        print("::error::expected package list is empty")
        return 1
    errors = []
    if args.config:
        cfg = Path(args.config).read_text()
        selected = set(re.findall(r"^CONFIG_PACKAGE_([A-Za-z0-9_-]+)=y$", cfg, re.M))
        dropped = [p for p in expected if p not in selected]
        if dropped:
            errors.append(f"defconfig dropped expected packages: {dropped}")
    if args.manifest:
        names = set()
        for ln in Path(args.manifest).read_text().splitlines():
            m = re.match(r"^(\S+)\s+-\s+(\S+)$", ln.strip())
            if m:
                names.add(m.group(1))
        if not names:
            errors.append("manifest parsed zero packages (format changed?)")
        missing = [p for p in expected if p not in names and p not in exempt]
        if missing:
            errors.append(f"manifest missing expected packages: {missing}")
        for name, reason in exempt.items():
            print(f"manifest-exempt: {name} ({reason})")
    if args.image:
        size = Path(args.image).stat().st_size
        print(f"image size: {size} (limit {MAX_IMAGE})")
        if not (MIN_IMAGE < size < MAX_IMAGE):
            errors.append(f"image size {size} outside ({MIN_IMAGE}, {MAX_IMAGE})")
    for e in errors:
        print(f"::error::{e}")
    if errors:
        return 1
    print(f"product gate OK: {len(expected)} expected packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
