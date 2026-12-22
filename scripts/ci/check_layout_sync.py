#!/usr/bin/env python3
"""Cross-check layout geometry constants across the three copies that
cannot share one source file (firmware shell, toolkit C, toolkit py).
Fail closed on drift (audit C1/H7)."""
import pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[2]
checks = [
    ("firmware/target/linux/zte/base-files/lib/functions/zte_layout.sh",
     ["4700000:b900000", "2700000:d900000", "2c00000:1d000000"]),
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
print("layout sync OK" if not err else "layout sync FAILED")
sys.exit(err)
