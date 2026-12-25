#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Artifact gate for bootweb-g7615av5-{native,uboothook}.uImage.

Checks: size, uImage header/data CRC, load/entry, arch/type,
ih_name exact vs board.h, zero timestamp (reproducibility),
required/forbidden string inventory, eth-variant marker/log-string
inventory (--variant native|uboot-hook, required: a wrong-variant
artifact must be rejected, not silently accepted), and (with
--elf) that recovery_button_pressed is not a stub and the ELF
constant/symbol inventory matches the variant (hook: no
NPPT/MDIO/PINMUX1 base constants, hook symbols present; native:
the reverse).

--self-test builds synthetic good/bad images and asserts the gate
accepts/rejects them, including a button-stub counterexample shaped
like the distributed binary (mov w0,wzr; ret + no gate strings).
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED_STRINGS = [
    b"ZXHN G7615AV5 (256MB)",
    b"bootcmd_fallback",
    b"partition@2700000",
    b"mtd read spi-nand0",
    b"#config-1",
]
FORBIDDEN_STRINGS = [
    b"G7611V2", b"G7715", b"F7610", b"HX5-FM1Pro",
    b"ZX133 BootWeb", b"G7615 BootWeb", b"vid=81", b"vid=155",
]
# mov w0, wzr ; ret  (the distributed binary's button_read stub)
STUB_BYTES = bytes.fromhex("e0031f2ac0035fd6")

VARIANTS = {
    "native": {
        "required": [b"BOOTWEB_ETH_VARIANT=native"],
        "forbidden": [b"BOOTWEB_ETH_VARIANT=uboot-hook",
                      b"RX hook slot not found", b"U-Boot eth0 @"],
        "elf_symbols": [],
        "elf_forbidden_symbols": ["uboot_call", "uboot_rx_wrapper",
                                  "bw_hook_rx_entry", "uboot_saved_gd"],
    },
    "uboot-hook": {
        "required": [b"BOOTWEB_ETH_VARIANT=uboot-hook",
                     b"U-Boot eth0 @", b"RX hook slot not found",
                     b"First RX frame received", b"invalid U-Boot gd"],
        "forbidden": [b"BOOTWEB_ETH_VARIANT=native"],
        "elf_symbols": ["uboot_call", "uboot_rx_wrapper",
                        "bw_hook_rx_entry", "uboot_saved_gd"],
        "elf_forbidden_symbols": ["zx_eth_hw_init", "phy_poll_once",
                                  "eth_poll_rx", "eth_tx_send"],
    },
}
# Native-driver hardware base constants.  This is a smoke inventory,
# not a proof of absence: a compiler could in principle construct a
# base by arithmetic from unrelated immediates.  It covers the
# forms actually observed (clang) plus the obvious GCC forms:
# movz/movk immediates (#0x1900, folded #0x19140000 / #0x192c0004)
# and adrp page targets (adrp x0, 0x19000000).  A raw LE32 byte
# scan was tried and rejected: the byte patterns occur by chance
# in WebUI rodata and ELF symbol tables (measured false positives
# on the hook ELF), so literal-pool bases remain a documented
# residual of this smoke check.  Families: NPPT 0x1900xxxx, XMAC
# 0x1914xxxx, NPPT_RST/IDM 0x192cxxxx, MDIO 0x14f0xxxx, PINMUX1
# 0x10e2xxxx, SERDES 0x1610xxxx, PP 0x1808/1809xxxx, SW
# 0x1a00xxxx, native ring buffers 0x9f7axxxx.  TOPCRM 0x10e1xxxx
# and GPIO 0x10d1xxxx are deliberately absent: both variants
# legitimately use them (NAND clock, reset, LEDs/buttons), so the
# gate cannot and does not claim anything about them.
HW_CONST_RE = re.compile(
    r"#0x(?:1900|1914|192c|14f0|10e2|1610|1808|1809|1a00|9f7a)"
    r"(?:[0-9a-f]{4})?\b"
    r"|\badrp\s+\w+,\s*0x(?:19|14f0|10e2|1610|180[89]|1a)[0-9a-f]{6}\b")


def _board_h() -> str:
    with open(os.path.join(ROOT, "bootweb", "board.h"), encoding="utf-8") as f:
        return f.read()


def board_ih_name() -> bytes:
    m = re.search(r'#define\s+BOOTWEB_IH_NAME\s+"([^"]+)"', _board_h())
    if not m:
        raise SystemExit("BOOTWEB_IH_NAME not found in board.h")
    return m.group(1).encode()


def board_load_addr() -> int:
    m = re.search(r"#define\s+BOOTWEB_LOAD_ADDR\s+(0x[0-9a-fA-F]+)U?", _board_h())
    if not m:
        raise SystemExit("BOOTWEB_LOAD_ADDR not found in board.h")
    return int(m.group(1), 16)


def check_uimage(path: str, variant: str) -> list:
    errors = []
    data = open(path, "rb").read()
    if len(data) > 0x40000:
        errors.append(f"size {len(data)} > 256 KiB")
    if len(data) < 64 + 4096:
        errors.append(f"size {len(data)} implausibly small")
        return errors
    magic, hcrc, ts, ih_size, load, entry, dcrc = struct.unpack(
        ">7I", data[:28])
    if magic != 0x27051956:
        errors.append("bad uImage magic")
    hdr = bytearray(data[:64])
    hdr[4:8] = b"\x00" * 4
    if zlib.crc32(bytes(hdr)) & 0xFFFFFFFF != hcrc:
        errors.append("header CRC mismatch")
    if ts != 0:
        errors.append(f"timestamp {ts} != 0 (not reproducible)")
    if 64 + ih_size != len(data):
        errors.append("ih_size does not match file size")
    want_addr = board_load_addr()
    if load != want_addr or entry != want_addr:
        errors.append(f"load/entry {load:#x}/{entry:#x} != board.h {want_addr:#x}")
    if data[28:32] != bytes([17, 22, 1, 0]):
        errors.append("arch/type not ARM64 standalone")
    want_name = board_ih_name().ljust(32, b"\x00")
    if data[32:64] != want_name:
        errors.append(f"ih_name {data[32:64]!r} != {want_name!r}")
    if zlib.crc32(data[64:]) & 0xFFFFFFFF != dcrc:
        errors.append("data CRC mismatch")
    for s in REQUIRED_STRINGS:
        if s not in data:
            errors.append(f"required string missing: {s!r}")
    for s in FORBIDDEN_STRINGS:
        if s in data:
            errors.append(f"forbidden other-model string present: {s!r}")
    spec = VARIANTS[variant]
    for s in spec["required"]:
        if s not in data:
            errors.append(f"variant {variant}: required string missing: {s!r}")
    for s in spec["forbidden"]:
        if s in data:
            errors.append(f"variant {variant}: wrong-variant string present: {s!r}")
    if STUB_BYTES in data and b"bootcmd_fallback" not in data:
        errors.append("button stub pattern present without gate strings "
                      "(distributed-binary shape)")
    return errors


def check_elf_not_stub(elf: str) -> list:
    errors = []
    try:
        out = subprocess.run(
            ["aarch64-linux-gnu-objdump", "-d",
             "--disassemble=recovery_button_pressed", elf],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"objdump unavailable/failed: {e}"]
    if out.returncode != 0:
        return [f"objdump failed: {out.stderr.strip()}"]
    body = out.stdout
    if "recovery_button_pressed" not in body:
        errors.append("recovery_button_pressed symbol not found")
    # Non-stub: either calls a gpio helper or reads the GPIO DATA
    # registers directly (0x10d1xxxx base inlined by the compiler).
    if "\tbl\t" not in body and "0x10d1" not in body:
        errors.append("recovery_button_pressed neither calls gpio "
                      "helper nor reads GPIO registers (stub?)")
    if "mov\tw0, wzr" in body and body.count("\n") < 8:
        errors.append("recovery_button_pressed looks like mov/ret stub")
    return errors


def check_elf_variant(elf: str, variant: str) -> list:
    errors = []
    try:
        dis = subprocess.run(["aarch64-linux-gnu-objdump", "-d", elf],
                             capture_output=True, text=True, timeout=120)
        sym = subprocess.run(["aarch64-linux-gnu-objdump", "-t", elf],
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"objdump unavailable/failed: {e}"]
    if dis.returncode != 0 or sym.returncode != 0:
        return ["objdump failed for variant check"]
    consts = HW_CONST_RE.findall(dis.stdout)
    if variant == "uboot-hook" and consts:
        errors.append(f"hook variant contains native-driver HW "
                      f"constants: {sorted(set(consts))}")
    if variant == "native" and not consts:
        errors.append("native variant contains no native-driver HW "
                      "constants (driver missing?)")
    spec = VARIANTS[variant]
    for name in spec["elf_symbols"]:
        if not re.search(rf"\b{re.escape(name)}(?:\.[\w.]+)?$",
                         sym.stdout, re.M):
            errors.append(f"variant {variant}: ELF symbol missing: {name}")
    for name in spec["elf_forbidden_symbols"]:
        if re.search(rf"\b{re.escape(name)}(?:\.[\w.]+)?$",
                     sym.stdout, re.M):
            errors.append(f"variant {variant}: wrong-variant ELF symbol: {name}")
    return errors


def make_uimage(payload: bytes, name: bytes) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    addr = board_load_addr()
    hdr0 = struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0, len(payload),
                       addr, addr, dcrc, 17, 22, 1, 0,
                       name.ljust(32, b"\x00"))
    hcrc = zlib.crc32(hdr0) & 0xFFFFFFFF
    hdr = struct.pack(">IIIIIIIBBBB32s", 0x27051956, hcrc, 0, len(payload),
                      addr, addr, dcrc, 17, 22, 1, 0,
                      name.ljust(32, b"\x00"))
    return hdr + payload


def self_test() -> int:
    base = b"\x00" * 4096 + b" ".join(REQUIRED_STRINGS) + b"\x00" * 1024
    native_payload = base + b" ".join(VARIANTS["native"]["required"])
    hook_payload = base + b" ".join(VARIANTS["uboot-hook"]["required"])
    cases = [
        ("good native", make_uimage(native_payload, board_ih_name()),
         "native", True),
        ("good uboot-hook", make_uimage(hook_payload, board_ih_name()),
         "uboot-hook", True),
        ("native artifact as uboot-hook",
         make_uimage(native_payload, board_ih_name()), "uboot-hook", False),
        ("uboot-hook artifact as native",
         make_uimage(hook_payload, board_ih_name()), "native", False),
        ("missing variant marker", make_uimage(base, board_ih_name()),
         "native", False),
        ("wrong ih_name", make_uimage(native_payload, b"ZX133 BootWeb"),
         "native", False),
        ("button stub shape",
         make_uimage(b"\x00" * 4096 + STUB_BYTES + b"\x00" * 1024,
                     board_ih_name()), "native", False),
        ("other model string",
         make_uimage(native_payload + b" G7611V2", board_ih_name()),
         "native", False),
        ("oversize", make_uimage(b"\x00" * 0x40000, board_ih_name()),
         "native", False),
    ]
    failures = 0
    with tempfile.TemporaryDirectory() as td:
        for name, blob, variant, want_ok in cases:
            path = os.path.join(td, "img.uImage")
            open(path, "wb").write(blob)
            errors = check_uimage(path, variant)
            ok = not errors
            status = "OK" if ok == want_ok else "FAIL"
            if ok != want_ok:
                failures += 1
            print(f"self-test {name}: gate={'accept' if ok else 'reject'} "
                  f"expected={'accept' if want_ok else 'reject'} [{status}]"
                  + (f" errors={errors}" if errors else ""))
    const_forms = [
        ("#0x19140000", True), ("#0x192c0004", True),
        ("adrp\tx0, 0x19000000", True), ("#0x10e20000", True),
        ("#0x9f7a", True), ("#0x10e1", False), ("#0x1a", False),
        ("#0x10d1", False),
    ]
    for text, want in const_forms:
        got = bool(HW_CONST_RE.search(text))
        status = "OK" if got == want else "FAIL"
        if got != want:
            failures += 1
        print(f"self-test const-form {text!r}: match={got} "
              f"expected={want} [{status}]")
    total = len(cases) + len(const_forms)
    print(f"check_artifact self-test: {total} cases, {failures} failures")
    return 1 if failures else 0


def main() -> int:
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    elf = None
    variant = None
    while args and args[0].startswith("--"):
        if args[0] == "--elf" and len(args) >= 2:
            elf, args = args[1], args[2:]
        elif args[0] == "--variant" and len(args) >= 2:
            variant, args = args[1], args[2:]
        else:
            print(__doc__)
            return 2
    if variant not in VARIANTS or len(args) != 1:
        print("usage: check_artifact.py --variant native|uboot-hook "
              "[--elf bootweb-<variant>.elf] <uImage>")
        return 2
    try:
        errors = check_uimage(args[0], variant)
    except OSError as e:
        print(f"ARTIFACT GATE FAIL: cannot read {args[0]}: {e}")
        return 1
    if elf:
        errors += check_elf_not_stub(elf)
        errors += check_elf_variant(elf, variant)
    if errors:
        for e in errors:
            print(f"ARTIFACT GATE FAIL: {e}")
        return 1
    print(f"ARTIFACT GATE OK: {args[0]} variant={variant} "
          f"({os.path.getsize(args[0])} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
