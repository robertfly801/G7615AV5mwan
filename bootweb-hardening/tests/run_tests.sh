#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
# Host tests for pure-logic headers. Usage:
#   tests/run_tests.sh [sysupgrade.bin]
# Default candidate path is the generic offline-test artifact.
set -eu
cd "$(dirname "$0")/.."
CANDIDATE="${1:-$HOME/workspace/g7615av5-offline-test/generic/zwrt-g7615av5-full-mwan3-squashfs-sysupgrade.bin}"
CC="${CC:-cc}"
CFLAGS="-O1 -Wall -Wextra -Werror -Ibootweb"
AV5="-DBOOTWEB_BOARD_G7615AV5=1"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

$CC $CFLAGS $AV5 tests/test_http_parse.c -o "$OUT/test_http_parse"
$CC $CFLAGS $AV5 tests/test_gate.c -o "$OUT/test_gate"
$CC $CFLAGS $AV5 tests/test_eth_hook.c -o "$OUT/test_eth_hook"
$CC $CFLAGS $AV5 tests/test_image_check.c tests/host_shims.c -o "$OUT/test_image_check"
$CC $CFLAGS $AV5 tests/test_fdt_patch.c tests/host_shims.c -o "$OUT/test_fdt_patch"
$CC $CFLAGS -DBOOTWEB_BOARD_G7615V2=1 tests/test_fdt_patch.c tests/host_shims.c -o "$OUT/test_fdt_patch_v2"
$CC $CFLAGS -DBOOTWEB_BOARD_G7615V2=1 tests/test_image_check.c tests/host_shims.c -o "$OUT/test_image_check_v2"

"$OUT/test_http_parse"
"$OUT/test_gate"
"$OUT/test_eth_hook"
if [ -f "$CANDIDATE" ]; then
	"$OUT/test_image_check" "$CANDIDATE"
	"$OUT/test_fdt_patch" "$CANDIDATE"
else
	echo "WARNING: candidate not found at $CANDIDATE; synthetic cases only" >&2
	"$OUT/test_image_check"
	"$OUT/test_fdt_patch"
fi
"$OUT/test_fdt_patch_v2"
"$OUT/test_image_check_v2"
echo "ALL HOST TESTS PASSED"
