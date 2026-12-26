#!/usr/bin/env python3
"""Blocking product gate (audit F5 + M2): defconfig + manifest + size
+ BootWeb-support product assertions.

Modes (combine as needed):
  --config zwrt/.config      every expected package still =y after defconfig
  --manifest <file.manifest> every expected package present by name
  --image <sysupgrade.bin>   size within (10 MB, 185 MiB UBI layout limit)
  --bootweb-tree <zwrt>      the build tree that produced --image really
                             carries BootWeb support (audit M2): platform.sh
                             unified-layout markers, DTS middle RW with all
                             other pre-kernel partitions still read-only,
                             files/usr/sbin/zte-boot present+executable+ELF
                             with its zx_bootweb_ctl symlink, and (with
                             --image) the sysupgrade tar contains
                             CONTROL/kernel/root with a FIT kernel.
                             A patch that silently did not apply must fail
                             here, not ship as a BootWeb-less image (H5).

Expected set: scripts/ci/expected-packages.txt (cross-checked against
build.yml by check_gates.py). A package whose manifest name legitimately
differs must carry an explicit '# manifest-exempt: <name> <reason>' line
in that file; exemptions apply to the manifest check only, never to the
defconfig check. Manifest versions are recorded in the artifact manifest
itself; pinning expected versions needs a reviewed baseline manifest and
is intentionally not invented here.
"""
import argparse
import os
import re
import sys
import tarfile
from pathlib import Path

# Unified-UBI size per board: AV5 bootweb-185, V2 bootweb-184
# (1 MiB shorter, tail BBT preserved). Image must fit its board UBI.
BOARDS = {
    "g7615av5": {"ubi_mib": 185, "dts": "zx279133-zte-g7615av5.dts",
                 "residence": "middle", "sysupgrade": "sysupgrade-zte_g7615av5"},
    "g7615v2": {"ubi_mib": 184, "dts": "zx279133-zte-g7615v2.dts",
                "residence": "preplugin", "sysupgrade": "sysupgrade-zte_g7615v2"},
}
MAX_IMAGE = 185 * 1024 * 1024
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



# Partitions that must stay read-only in the shipped DTS (audit M1:
# middle is the ONLY writable pre-kernel partition).
RO_PARTITIONS = ("u-boot", "others", "parameter tags", "wlan", "usercfg")


def _dts_partition_block(dts_text, label):
    """Return the body of the partition node with this label, or None."""
    m = re.search(
        r'partition@[0-9a-fA-F]+\s*\{\s*label\s*=\s*"' + re.escape(label) +
        r'";(.*?)^\s*\};', dts_text, re.S | re.M)
    return m.group(1) if m else None


def check_bootweb_tree(tree, image, board="g7615av5"):
    errors = []
    tree = Path(tree)
    plat = tree / "target/linux/zte/base-files/lib/upgrade/platform.sh"
    if not plat.is_file():
        errors.append(f"bootweb-tree: missing {plat}")
    else:
        text = plat.read_text(errors="replace")
        for marker in ("zte_single_slot_do_upgrade", "zte_layout_probe"):
            if marker not in text:
                errors.append(
                    f"bootweb-tree: platform.sh lacks {marker} "
                    "(unified-layout sysupgrade support not in image)")

    spec = BOARDS[board]
    dts = (tree / "target/linux/zte/files/arch/arm64/boot/dts/zte/"
           / spec["dts"])
    if not dts.is_file():
        errors.append(f"bootweb-tree: missing {dts}")
    else:
        text = dts.read_text(errors="replace")
        mid = _dts_partition_block(text, spec["residence"])
        if mid is None:
            errors.append(f"bootweb-tree: DTS has no {spec['residence']} partition")
        elif "read-only" in mid:
            errors.append(
                f"bootweb-tree: DTS {spec['residence']} is still read-only "
                "(apply_bootweb_support.sh did not take effect; "
                "zte-boot could not switch boot mode)")
        for label in RO_PARTITIONS:
            block = _dts_partition_block(text, label)
            if block is None:
                errors.append(f"bootweb-tree: DTS has no {label} partition")
            elif "read-only" not in block:
                errors.append(
                    f"bootweb-tree: DTS {label} lost read-only "
                    "(only the residence partition may be writable, audit M1)")

    zte_boot = tree / "files/usr/sbin/zte-boot"
    if not zte_boot.is_file():
        errors.append("bootweb-tree: files/usr/sbin/zte-boot missing "
                      "(--with-userland did not stage it)")
    else:
        if not os.access(zte_boot, os.X_OK):
            errors.append("bootweb-tree: zte-boot is not executable")
        if zte_boot.read_bytes()[:4] != b"\x7fELF":
            errors.append("bootweb-tree: zte-boot is not an ELF binary")
    ctl = tree / "files/usr/sbin/zx_bootweb_ctl"
    if not ctl.is_symlink() or os.readlink(ctl) != "zte-boot":
        errors.append("bootweb-tree: zx_bootweb_ctl symlink -> zte-boot missing")

    if image:
        try:
            with tarfile.open(image) as tf:
                names = set(tf.getnames())
                base = spec["sysupgrade"]
                for member in (f"{base}/CONTROL", f"{base}/kernel",
                               f"{base}/root"):
                    if member not in names:
                        errors.append(
                            f"bootweb-tree: sysupgrade tar missing {member}")
                if f"{base}/CONTROL" in names:
                    control = tf.extractfile(f"{base}/CONTROL").read().decode(errors="replace")
                    want = "BOARD=" + base.removeprefix("sysupgrade-")
                    if want not in control.splitlines():
                        errors.append(
                            f"bootweb-tree: CONTROL lacks exact {want!r} "
                            "(cross-board image?)")
                if f"{base}/kernel" in names:
                    head = tf.extractfile(f"{base}/kernel").read(4)
                    if head != bytes.fromhex("d00dfeed"):
                        errors.append(
                            "bootweb-tree: sysupgrade kernel member "
                            "is not a FIT image")
        except Exception as e:
            errors.append(f"bootweb-tree: sysupgrade tar unreadable: {e}")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", default="scripts/ci/expected-packages.txt")
    ap.add_argument("--config")
    ap.add_argument("--manifest")
    ap.add_argument("--image")
    ap.add_argument("--bootweb-tree")
    ap.add_argument("--board", choices=sorted(BOARDS), default="g7615av5")
    args = ap.parse_args()
    if not (args.config or args.manifest or args.image or args.bootweb_tree):
        ap.error("nothing to check")
    expected, exempt = [], {}
    if args.config or args.manifest:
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
        limit = BOARDS[args.board]["ubi_mib"] * 1024 * 1024
        print(f"image size: {size} (limit {limit}, board {args.board})")
        if not (MIN_IMAGE < size < limit):
            errors.append(f"image size {size} outside ({MIN_IMAGE}, {limit})")
    if args.bootweb_tree:
        errors.extend(check_bootweb_tree(args.bootweb_tree, args.image, args.board))
    for e in errors:
        print(f"::error::{e}")
    if errors:
        return 1
    print(f"product gate OK: {len(expected)} expected packages"
          + (" + bootweb-tree assertions" if args.bootweb_tree else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
