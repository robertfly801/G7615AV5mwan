#!/usr/bin/env python3
"""Cross-check layout geometry constants across the three copies that
cannot share one source file (firmware shell, toolkit C, toolkit py).
Fail closed on drift (audit C1/H7)."""
import pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[2]
checks = [
    ("firmware/target/linux/zte/base-files/lib/functions/zte_layout.sh",
     ["4700000:b900000", "4700000:b800000", "2700000:d900000",
      "2700000:d800000", "2c00000:1d000000"]),
    ("firmware/target/linux/zte/base-files/lib/upgrade/platform.sh",
     ["bootweb-185|bootweb-184|legacy-217"]),
    ("bootweb-hardening/bootweb/board_g7615v2.h",
     ["BOARD_FDT_DST_UBI_SIZE 0x0b800000U", "BOARD_UBI_NR_BLKS 1472U",
      '"G7615V2 BootWeb"']),
    ("bootweb-hardening/bootweb/board_g7615av5.h",
     ["BOARD_FDT_DST_UBI_SIZE 0x0b900000U", "BOARD_UBI_NR_BLKS 1480U",
      '"G7615AV5 BootWeb"']),
    ("toolkit/scripts/flash_g7615av5.py",
     ["LEGACY_UBI_OFFSET = 0x2700000", "LEGACY_UBI_SIZE = 0xD900000"]),
    ("toolkit/tools/zte_boot.c", ["oem_boot_safe"]),
]
err = 0
for rel, needles in checks:
    text = (ROOT / rel).read_text(errors="replace")
    for n in needles:
        if n not in text:
            print(f"::error::{rel}: missing {n}")
            err = 1

# Parsed geometry assertions (review R2): substring presence cannot
# catch a wrong size, e.g. V2 plugin_data 0x6700000 instead of
# 0x6800000, which truncates OEM backup/restore by 1 MiB. Parse the
# two hw.c OEM mtd tables and the board headers and recompute.
ERASE = 0x20000
UBI_OFF = 0x4700000
BOARDS = {
    # board: (header, table index in hw.c, flash end the table must
    # reach exactly: AV5 flash tail / V2 BBT start)
    "g7615av5": ("bootweb-hardening/bootweb/board_g7615av5.h", 0, 0x10000000),
    "g7615v2": ("bootweb-hardening/bootweb/board_g7615v2.h", 1, 0x0FF00000),
}
hw = (ROOT / "bootweb-hardening/bootweb/hw.c").read_text(errors="replace")
tables = re.findall(r"g_mtd_table\[11\] = \{(.*?)\};", hw, re.S)
if len(tables) != 2:
    print(f"::error::hw.c: expected 2 mtd tables, parsed {len(tables)}")
    err = 1
    tables = tables + [""] * (2 - len(tables))
for board, (hdr, tidx, flash_end) in BOARDS.items():
    entries = [(name, int(off, 16), int(size, 16)) for name, off, size in
               re.findall(r'\{\s*"([a-z0-9_-]+)",\s*(0x[0-9a-fA-F]+)U,\s*'
                          r'(0x[0-9a-fA-F]+)U\s*\}', tables[tidx])]
    if len(entries) != 11:
        print(f"::error::{board}: mtd table parsed {len(entries)} entries, want 11")
        err = 1
        continue
    pos = 0
    for name, off, size in entries:
        if off != pos or size == 0 or size % ERASE:
            print(f"::error::{board}: {name} off={off:#x} size={size:#x} "
                  f"breaks contiguity at {pos:#x}")
            err = 1
        pos = off + size
    if pos != flash_end:
        print(f"::error::{board}: mtd table ends {pos:#x}, want {flash_end:#x}")
        err = 1
    text = (ROOT / hdr).read_text(errors="replace")
    consts = {}
    for key in ("BOARD_UBI_NR_BLKS", "BOARD_UBI_MIN_GOOD",
                "BOARD_FDT_SRC_UBI_SIZE", "BOARD_FDT_DST_UBI_SIZE"):
        m = re.search(rf"#define {key} (0x[0-9a-fA-F]+|\d+)U", text)
        if not m:
            print(f"::error::{board}: {key} not parsed from {hdr}")
            err = 1
        else:
            consts[key] = int(m.group(1), 0)
    if len(consts) == 4:
        if consts["BOARD_FDT_DST_UBI_SIZE"] != consts["BOARD_UBI_NR_BLKS"] * ERASE:
            print(f"::error::{board}: DST size != NR_BLKS * erase")
            err = 1
        if UBI_OFF + consts["BOARD_FDT_DST_UBI_SIZE"] != flash_end:
            print(f"::error::{board}: UBI end != flash end {flash_end:#x}")
            err = 1
        if consts["BOARD_UBI_MIN_GOOD"] != consts["BOARD_UBI_NR_BLKS"] - 80:
            print(f"::error::{board}: MIN_GOOD != NR_BLKS - 80")
            err = 1
        if consts["BOARD_FDT_SRC_UBI_SIZE"] - consts["BOARD_FDT_DST_UBI_SIZE"] != 0x2000000:
            print(f"::error::{board}: SRC-DST != kernel1 32 MiB span")
            err = 1
print("layout sync OK" if not err else "layout sync FAILED")
sys.exit(err)
