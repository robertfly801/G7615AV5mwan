#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Installer layout gate: real-device /proc/mtd fixtures.

Regression for 2026-12-27 flash verification: detect_board_layout
crashed with NameError on every board and rejected the real OEM
"parameter tags" (space) partition name. Fixtures keep the exact
device form (registration order, space name, zero-padded sizes).
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "install_from_telnet",
    os.path.join(HERE, "..", "bootweb", "install_from_telnet.py"))
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

# G7615V2 telecom P1T2, verbatim /proc/mtd (registration order is
# NOT offset order; dbus is mtd8, kernel1 mtd9).
V2_MTD = """dev:    size   erasesize  name
mtd0: 10000000 00020000 "whole flash"
mtd1: 00300000 00020000 "u-boot"
mtd2: 00200000 00020000 "others"
mtd3: 00200000 00020000 "parameter tags"
mtd4: 00200000 00020000 "wlan"
mtd5: 00800000 00020000 "usercfg"
mtd6: 01000000 00020000 "framework"
mtd7: 01000000 00020000 "framework1"
mtd8: 00600000 00020000 "dbus"
mtd9: 03000000 00020000 "kernel1"
mtd10: 03000000 00020000 "kernel2"
mtd11: 06800000 00020000 "plugin_data"
mtd12: 02420000 00020000 "rootfs1"
mtd13: 02a40000 00020000 "rootfs2"
"""
V2_EVIDENCE = "G7615V2\nconsole=ttyAMA0 vid=77 root=/dev/mtdblock13\nZTE 133\n"

# G7615AV5 synthetic form (toolkit mtdparts sizes; numbering
# discovered, not assumed): middle residence.
AV5_MTD = """dev:    size   erasesize  name
mtd0: 00300000 00020000 "u-boot"
mtd1: 00200000 00020000 "others"
mtd2: 00200000 00020000 "parameter tags"
mtd3: 00200000 00020000 "wlan"
mtd4: 00800000 00020000 "usercfg"
mtd5: 00600000 00020000 "middle"
mtd6: 03000000 00020000 "kernel1"
mtd7: 03000000 00020000 "kernel2"
mtd8: 02c00000 00020000 "osgi1"
mtd9: 02c00000 00020000 "osgi2"
mtd10: 03100000 00020000 "plugin_data"
"""
AV5_EVIDENCE = "G7615AV5\nvid=104 root=/dev/mtdblock12\n"

FAILURES = []


def check(name, fn):
    try:
        fn()
        print(f"PASS {name}")
    except Exception as e:  # noqa: BLE001 - gate reports every case
        FAILURES.append(name)
        print(f"FAIL {name}: {e}")


def expect_refuse(name, fn):
    def run():
        try:
            fn()
        except (RuntimeError, SystemExit):
            return
        raise AssertionError("was not refused")
    check(name, run)


def v2_ok():
    backup, residence = MOD.detect_board_layout(V2_EVIDENCE, V2_MTD, "g7615v2")
    assert residence == ("dbus", 8), residence
    names = [n for _, n, _ in backup]
    assert names == ["u-boot", "others", "parameter tags", "wlan",
                     "usercfg", "dbus"], names
    assert [i for i, _, _ in backup] == [1, 2, 3, 4, 5, 8]


def av5_ok():
    backup, residence = MOD.detect_board_layout(AV5_EVIDENCE, AV5_MTD, "g7615av5")
    assert residence == ("middle", 5), residence
    assert [n for _, n, _ in backup][-1] == "middle"


check("v2-real-fixture", v2_ok)
check("av5-fixture", av5_ok)
expect_refuse("v2-evidence-as-av5",
              lambda: MOD.detect_board_layout(V2_EVIDENCE, V2_MTD, "g7615av5"))
expect_refuse("av5-evidence-as-v2",
              lambda: MOD.detect_board_layout(AV5_EVIDENCE, AV5_MTD, "g7615v2"))
expect_refuse("unknown-layout-size",
              lambda: MOD.detect_board_layout(
                  V2_EVIDENCE, V2_MTD.replace('mtd8: 00600000', 'mtd8: 00200000'),
                  "g7615v2"))
expect_refuse("missing-partition",
              lambda: MOD.detect_board_layout(
                  V2_EVIDENCE,
                  "\n".join(l for l in V2_MTD.splitlines() if '"wlan"' not in l),
                  "g7615v2"))
expect_refuse("missing-residence",
              lambda: MOD.detect_board_layout(
                  V2_EVIDENCE,
                  "\n".join(l for l in V2_MTD.splitlines() if '"dbus"' not in l),
                  "g7615v2"))
expect_refuse("foreign-marker",
              lambda: MOD.detect_board_layout(
                  V2_EVIDENCE + "G7611V2\n", V2_MTD, "g7615v2"))
check("residence-not-mounted",
      lambda: MOD.check_residence_not_mounted(
          "/dev/root / jffs2 ro 0 0\n/dev/mtdblock5 /userconfig jffs2 rw 0 0\n",
          ("dbus", 8)))
check("residence-prefix-not-mounted",
      lambda: MOD.check_residence_not_mounted(
          "/dev/mtdblock80 /mnt/other jffs2 rw 0 0\n", ("dbus", 8)))
expect_refuse("residence-mounted-dbus",
              lambda: MOD.check_residence_not_mounted(
                  "/dev/mtdblock8 /usr/local/ct jffs2 rw,relatime 0 0\n",
                  ("dbus", 8)))
expect_refuse("residence-mounted-by-name",
              lambda: MOD.check_residence_not_mounted(
                  "mtd:dbus /usr/local/ct jffs2 rw 0 0\n", ("dbus", 8)))
expect_refuse("residence-mounted-bare",
              lambda: MOD.check_residence_not_mounted(
                  "mtdblock8 /usr/local/ct jffs2 rw 0 0\n", ("dbus", 8)))
expect_refuse("mounts-empty-refused",
              lambda: MOD.check_residence_not_mounted("", ("dbus", 8)))
expect_refuse("residence-mounted-middle",
              lambda: MOD.check_residence_not_mounted(
                  "/dev/mtdblock5 /mnt/middle jffs2 rw 0 0\n", ("middle", 5)))
# Legacy parameter name forms and residence aliases stay accepted.
for form in ("parameter_tags", "parameter-tags"):
    check(f"legacy-name-{form}",
          lambda form=form: MOD.detect_board_layout(
              V2_EVIDENCE, V2_MTD.replace("parameter tags", form), "g7615v2"))
check("residence-alias-preplugin",
      lambda: MOD.detect_board_layout(
          V2_EVIDENCE, V2_MTD.replace('"dbus"', '"preplugin"'), "g7615v2"))

if FAILURES:
    print(f"{len(FAILURES)} installer layout case(s) FAILED")
    sys.exit(1)
print("installer layout gate: all cases pass")
