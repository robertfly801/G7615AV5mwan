#!/usr/bin/env bash
# Build Stage-1 compact transit initramfs.itb for ZTE ZXHN G7615AV5 from source.
# Same recipe as the "Build Stage 1" step of .github/workflows/build-zwrt-g7615av5.yml.
#
# Usage (PowerShell, in the folder where you cloned this repo):
#   wsl -u root -- bash scripts/wsl_build_g7615av5.sh
# Root is only used to apt-install build dependencies; compiling runs as your normal WSL user.
# Results go to firmware/. Options (ZWRT_SRC, BUILD_DIR, ...): see wsl_build_common.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/wsl_build_common.sh"

build_transit() {
  cd "$BUILD_DIR"
  rm -rf "$BUILD_DIR/files" "$BUILD_DIR/package/luci-theme-winbox"

  echo "[*] Updating & installing feeds"
  ./scripts/feeds update -a
  ./scripts/feeds install -a

  echo "[*] Configuring zte_g7615av5 compact transit initramfs"
  cat > .config <<'EOF'
CONFIG_TARGET_zte=y
CONFIG_TARGET_zte_zx279133=y
CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615av5=y
CONFIG_TARGET_ROOTFS_INITRAMFS=y
CONFIG_DEVEL=y
CONFIG_CCACHE=y
EOF
  make defconfig
  make tools/missing-macros/clean
  rm -f "$ZWRT_OUT_SUBDIR"/*g7615av5*

  echo "[*] Downloading sources & building (-j$JOBS)"
  make download -j"$JOBS"
  bash "$REPO_DIR/scripts/apply_bootweb_support.sh" "$BUILD_DIR"
  if compgen -G "staging_dir/toolchain-*/bin/*-gcc" >/dev/null; then
    (set +o pipefail; yes "" | make target/linux/compile -j"$JOBS") || make target/linux/compile -j"$JOBS" < /dev/null
  fi
  (set +o pipefail; yes "" | make -j"$JOBS") || make -j"$JOBS" < /dev/null
}

collect_transit() {
  zwrt_collect . '*g7615av5*initramfs*.itb' zwrt-zte-zx279133-zte_g7615av5-initramfs.itb
  zwrt_finish_collect .
}

zwrt_main build_g7615av5.log build_transit collect_transit
