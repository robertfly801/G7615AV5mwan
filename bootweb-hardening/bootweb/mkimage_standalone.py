#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Wrap raw ARM64 standalone binary into a U-Boot legacy uImage.

ih_name and load/entry address are parsed from board.h (single
source of truth) and cannot be overridden on the command line; the
optional address argument, if given, must match board.h. Timestamp
is fixed at 0 for reproducible builds.
"""
import os
import re
import struct
import sys
import zlib

IH_MAGIC = 0x27051956
IH_OS_U_BOOT = 17
IH_ARCH_ARM64 = 22
IH_TYPE_STANDALONE = 1
IH_COMP_NONE = 0
MAX_UIMAGE_SIZE = 0x40000


def board_ih_name(board="g7615av5") -> bytes:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, f"board_{board}.h"), "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'#define\s+BOOTWEB_IH_NAME\s+"([^"]+)"', text)
    if not m:
        raise SystemExit("ERROR: BOOTWEB_IH_NAME not found in board.h")
    name = m.group(1).encode("ascii")
    if len(name) > 32:
        raise SystemExit("ERROR: BOOTWEB_IH_NAME longer than 32 bytes")
    return name


def board_load_addr(board="g7615av5") -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, f"board_{board}.h"), "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"#define\s+BOOTWEB_LOAD_ADDR\s+(0x[0-9a-fA-F]+)U?", text)
    if not m:
        raise SystemExit("ERROR: BOOTWEB_LOAD_ADDR not found in board.h")
    return int(m.group(1), 16)


def main() -> int:
    board = "g7615av5"
    argv = sys.argv[1:]
    if argv[:1] == ["--board"]:
        board, argv = argv[1], argv[2:]
    if board not in ("g7615av5", "g7615v2") or len(argv) not in (2, 3):
        print(f"Usage: {sys.argv[0]} [--board g7615av5|g7615v2] <in.bin> <out.uImage> [load_addr_hex]")
        print("ih_name/load addr come from board.h and cannot be overridden.")
        return 1
    in_path, out_path = argv[0], argv[1]
    addr = board_load_addr(board)
    if len(argv) == 3 and int(argv[2], 16) != addr:
        print(f"ERROR: load/entry must be board.h BOOTWEB_LOAD_ADDR "
              f"{addr:#x}, got {argv[2]}")
        return 1
    data = open(in_path, "rb").read()
    if len(data) + 64 > MAX_UIMAGE_SIZE:
        print(f"ERROR: image {len(data) + 64} B exceeds 256 KiB BootWeb slot")
        return 1
    dcrc = zlib.crc32(data) & 0xFFFFFFFF
    name = board_ih_name(board).ljust(32, b"\x00")
    hdr_wo_hcrc = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC, 0, 0, len(data), addr, addr, dcrc,
        IH_OS_U_BOOT, IH_ARCH_ARM64, IH_TYPE_STANDALONE, IH_COMP_NONE,
        name,
    )
    hcrc = zlib.crc32(hdr_wo_hcrc) & 0xFFFFFFFF
    hdr = struct.pack(
        ">IIIIIIIBBBB32s",
        IH_MAGIC, hcrc, 0, len(data), addr, addr, dcrc,
        IH_OS_U_BOOT, IH_ARCH_ARM64, IH_TYPE_STANDALONE, IH_COMP_NONE,
        name,
    )
    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(data)
    print(f"Created {out_path}: payload={len(data)} B, "
          f"total={len(data) + 64} B, dcrc=0x{dcrc:08x}, "
          f"ih_name={board_ih_name(board).decode()!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
