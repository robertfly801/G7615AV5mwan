#!/usr/bin/env bash
# Apply ZTE-BootWeb compatibility to a ZWRT source/build tree
# (G7615AV5 default, G7615V2 via --board g7615v2):
#  1. Assert firmware platform.sh carries unified-layout sysupgrade
#     support (zte_single_slot_*); no branch injection (audit C3).
#  2. Allow read-write access ONLY to `partition@1100000` (`middle`) in
#     `zx279133-zte-g7615av5.dts` (keeping `u-boot`, `others`, `parameter tags`,
#     `wlan`, `usercfg` strictly `read-only;`) so userland `zte-boot` can switch
#     next-boot mode (`owrt` / `bootweb` / `oem`) and update BootWeb.
#  3. When `--with-userland` is passed, cross-compile `tools/zte_boot.c` into
#     `$BUILD_DIR/files/usr/sbin/zte-boot` (with symlink `zx_bootweb_ctl`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

WITH_USERLAND=0
BOARD=g7615av5
while [ $# -gt 0 ]; do
  case "$1" in
    --with-userland) WITH_USERLAND=1; shift ;;
    --board) BOARD="${2:?--board needs a value}"; shift 2 ;;
    *) break ;;
  esac
done
case "$BOARD" in
  g7615av5) DTS_NAME=zx279133-zte-g7615av5.dts; RESIDENCE=middle ;;
  g7615v2)  DTS_NAME=zx279133-zte-g7615v2.dts;  RESIDENCE=preplugin ;;
  *) echo "unknown board $BOARD (expect g7615av5|g7615v2)" >&2; exit 1 ;;
esac
export BOARD DTS_NAME RESIDENCE

BUILD_ROOT="${1:-.}"
cd "$BUILD_ROOT"

echo "[*] Applying ZTE-BootWeb unified-UBI sysupgrade & $RESIDENCE-partition RW support ($BOARD)"
python3 - <<'PY'
from pathlib import Path

# Unified-layout sysupgrade support lives in firmware platform.sh
# (zte_single_slot_*, audit C3/C4) since the complete-repo merge; this
# script no longer injects branches into platform.sh. Assert it is
# present so an old firmware tree fails loudly instead of silently
# losing unified-layout upgrade support.
plat_path = Path("target/linux/zte/base-files/lib/upgrade/platform.sh")
plat = plat_path.read_text(encoding="utf-8")
if "zte_single_slot_do_upgrade" not in plat or "zte_layout_probe" not in plat:
    raise SystemExit("firmware platform.sh lacks single-slot layout support; refusing to patch")
print("  [=] platform.sh single-slot support present (no injection)")

import os
_dts_name = os.environ["DTS_NAME"]
_residence = os.environ["RESIDENCE"]
dts_candidates = [Path("target/linux/zte/files/arch/arm64/boot/dts/zte") / _dts_name]
dts_candidates.extend(Path(".").glob("build_dir/target-*/linux-zte_zx279133/linux-*/arch/arm64/boot/dts/zte/" + _dts_name))

old_mid = (
    '\t\t\tpartition@1100000 {\n'
    '\t\t\t\tlabel = "' + _residence + '";\n'
    '\t\t\t\treg = <0x01100000 0x00600000>;\n'
    '\t\t\t\tread-only;\n'
    '\t\t\t};'
)
new_mid = (
    '\t\t\tpartition@1100000 {\n'
    '\t\t\t\tlabel = "' + _residence + '";\n'
    '\t\t\t\treg = <0x01100000 0x00600000>;\n'
    '\t\t\t};'
)

changed_dts = False
for dp in dts_candidates:
    if not dp.is_file():
        continue
    s = dp.read_text(encoding="utf-8")
    if old_mid in s:
        s = s.replace(old_mid, new_mid, 1)
        dp.write_text(s, encoding="utf-8")
        changed_dts = True
        print("  [+] Enabled RW on", _residence, "partition in", dp)
    elif new_mid in s:
        print("  [=]", _residence, "partition already RW in", dp)
    else:
        raise SystemExit(f"Could not find partition@1100000 in {dp}")

# Audit M1/M2 guard: middle must be the ONLY writable pre-kernel
# partition. If a future DTS edit drops read-only elsewhere (or the
# middle patch above silently stops matching), fail the build here
# instead of shipping a wider writable boot chain.
import re as _re
_src_dts = dts_candidates[0].read_text(encoding="utf-8")
def _block(label):
    m = _re.search(
        r'partition@[0-9a-fA-F]+\s*\{\s*label\s*=\s*"' + _re.escape(label) +
        r'";(.*?)\n\t\t\t\};', _src_dts, _re.S)
    return m.group(1) if m else None
_mid = _block(_residence)
if _mid is None or "read-only" in _mid:
    raise SystemExit(f"{_residence} partition is not RW after patch; refusing")
for _label in ("u-boot", "others", "parameter tags", "wlan", "usercfg"):
    _b = _block(_label)
    if _b is None or "read-only" not in _b:
        raise SystemExit(f"{_label} partition lost read-only; refusing (audit M1)")
print(f"  [=] {_residence} RW, u-boot/others/tags/wlan/usercfg still read-only")

if changed_dts:
    for p in Path(".").glob("build_dir/target-*/linux-zte_zx279133/*" + os.environ["BOARD"] + "*.dtb"):
        p.unlink(missing_ok=True)
    for p in Path(".").glob("build_dir/target-*/linux-zte_zx279133/linux-*/arch/arm64/boot/dts/zte/*" + os.environ["BOARD"] + "*.dtb"):
        p.unlink(missing_ok=True)
PY

# Always clean base-files build dir if platform.sh is newer than any staged base-files stamp
rm -rf build_dir/target-*/linux-zte_zx279133/base-files*

if [ "$WITH_USERLAND" -eq 1 ]; then
  ZTE_BOOT_SRC="$TOOLKIT_ROOT/tools/zte_boot.c"
  if [ ! -f "$ZTE_BOOT_SRC" ]; then
    echo "[!] Missing $ZTE_BOOT_SRC" >&2
    exit 1
  fi
  if ! compgen -G "staging_dir/toolchain-*/bin/aarch64-openwrt-linux-*-gcc" >/dev/null; then
    echo "[*] Cross-toolchain not built yet; running make toolchain/install first..."
    make toolchain/install -j"${JOBS:-$(nproc)}"
  fi
  CROSS_GCC="$(ls staging_dir/toolchain-*/bin/aarch64-openwrt-linux-*-gcc | head -n1)"
  STAGING_DIR="$(cd "$(dirname "$CROSS_GCC")/../.." && pwd)"
  export STAGING_DIR
  mkdir -p files/usr/sbin
  chmod 0755 files files/usr files/usr/sbin
  echo "[*] Compiling zte-boot ($ZTE_BOOT_SRC) with $CROSS_GCC"
  "$CROSS_GCC" -Os -s -Wall -Wextra -o files/usr/sbin/zte-boot "$ZTE_BOOT_SRC"
  chmod 0755 files/usr/sbin/zte-boot
  ln -sf zte-boot files/usr/sbin/zx_bootweb_ctl
  # Audit M2: staged userland must be a real executable ELF, not an
  # empty/truncated artifact of a half-failed cross-compile.
  [ -x files/usr/sbin/zte-boot ] || { echo "[!] zte-boot not executable" >&2; exit 1; }
  [ "$(head -c 4 files/usr/sbin/zte-boot | od -An -tx1 | tr -d ' \n')" = "7f454c46" ] || {
    echo "[!] zte-boot is not an ELF binary" >&2; exit 1; }
  [ "$(readlink files/usr/sbin/zx_bootweb_ctl)" = "zte-boot" ] || {
    echo "[!] zx_bootweb_ctl symlink wrong" >&2; exit 1; }
fi
