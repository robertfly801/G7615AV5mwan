#!/usr/bin/env bash
# Apply ZTE-BootWeb compatibility to a ZWRT source/build tree for G7615AV5:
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
if [ "${1:-}" = "--with-userland" ]; then
  WITH_USERLAND=1
  shift
fi

BUILD_ROOT="${1:-.}"
cd "$BUILD_ROOT"

echo "[*] Applying ZTE-BootWeb unified-UBI sysupgrade & middle-partition RW support"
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

dts_candidates = [Path("target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615av5.dts")]
dts_candidates.extend(Path(".").glob("build_dir/target-*/linux-zte_zx279133/linux-*/arch/arm64/boot/dts/zte/zx279133-zte-g7615av5.dts"))

old_mid = (
    '\t\t\tpartition@1100000 {\n'
    '\t\t\t\tlabel = "middle";\n'
    '\t\t\t\treg = <0x01100000 0x00600000>;\n'
    '\t\t\t\tread-only;\n'
    '\t\t\t};'
)
new_mid = (
    '\t\t\tpartition@1100000 {\n'
    '\t\t\t\tlabel = "middle";\n'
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
        print("  [+] Enabled RW on middle partition in", dp)
    elif new_mid in s:
        print("  [=] middle partition already RW in", dp)
    else:
        raise SystemExit(f"Could not find partition@1100000 in {dp}")

if changed_dts:
    for p in Path(".").glob("build_dir/target-*/linux-zte_zx279133/*g7615av5*.dtb"):
        p.unlink(missing_ok=True)
    for p in Path(".").glob("build_dir/target-*/linux-zte_zx279133/linux-*/arch/arm64/boot/dts/zte/*g7615av5*.dtb"):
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
fi
