#!/usr/bin/env python3
"""Patch G7615AV5 BootWeb uImage: restore Reset-button detection.

Root cause (verified by disassembly of tools/bootweb-g7615av5.uImage):
  button_read() at VA 0x8f000b3c is an empty stub: `mov w0, wzr; ret`.
  The 3s "Hold Reset button" loop therefore never sees a press.

Reset button hardware (fxfall/ZWRT DTS zx279133-zte-g7615av5.dts):
  gpio1 pin 9, GPIO_ACTIVE_LOW. gpio1 base 0x10d10040 (zx279133.dtsi).
  GPIO DATA register offset 0x14 (patches-7.3/120-gpio-zx279133.patch),
  so button state = bit9 of *(volatile uint16_t*)0x10d10054, 0 = pressed.

Patch (call site in the 3s loop, VA 0x8f008c30..0x8f008c48):
  mov  w9, #0x54
  movk w9, #0x10d1, lsl #16
  ldrh w21, [x9]
  and  w21, w21, #0x200     ; pressed -> w21 == 0
  nop                       ; (was LED blink arg)
  nop                       ; (was LED blink call; cosmetic only)
  cbnz w21, not_pressed     ; (was cbz; polarity flipped for active-low)
Then recompute uImage data CRC and header CRC.
"""
import struct, sys, zlib

src, dst = sys.argv[1], sys.argv[2]
d = bytearray(open(src, 'rb').read())
assert d[:4] == bytes.fromhex('27051956'), 'not a uImage'
body = bytearray(d[64:])
base = 0x8f000000

def put(va, word):
    off = va - base
    body[off:off+4] = struct.pack('<I', word)

def get(va):
    off = va - base
    return struct.unpack('<I', body[off:off+4])[0]

# sanity: stub and call site match the analysed build
assert get(0x8f000b3c) == 0x2a1f03e0, hex(get(0x8f000b3c))  # mov w0,wzr
assert get(0x8f008c30) == 0x97ffdfc3, hex(get(0x8f008c30))  # bl button_read

put(0x8f008c30, 0x52800a89)  # mov  w9, #0x54
put(0x8f008c34, 0x72a21a29)  # movk w9, #0x10d1, lsl #16
put(0x8f008c38, 0x79400135)  # ldrh w21, [x9]
put(0x8f008c3c, 0x121702b5)  # and  w21, w21, #0x200
put(0x8f008c40, 0xd503201f)  # nop
put(0x8f008c44, 0xd503201f)  # nop
put(0x8f008c48, 0x350000b5)  # cbnz w21, +0x14 (0x8f008c5c)

hdr = bytearray(d[:64])
struct.pack_into('>I', hdr, 24, zlib.crc32(body) & 0xffffffff)  # data CRC
struct.pack_into('>I', hdr, 4, 0)
struct.pack_into('>I', hdr, 4, zlib.crc32(hdr) & 0xffffffff)    # header CRC
open(dst, 'wb').write(hdr + body)
print('patched ->', dst)
