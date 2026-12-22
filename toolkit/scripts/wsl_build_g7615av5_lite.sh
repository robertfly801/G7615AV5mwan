#!/usr/bin/env bash
# Build ZWRT for ZTE ZXHN G7615AV5 from source: Lite edition (FTTR slave).
# ZWRT's default package set plus a few tools. Out of the box it is an ordinary
# router; connected to the FTTR port of a ZWRT master it turns into an access point.
#
# Usage (PowerShell, in the folder where you cloned this repo):
#   wsl -u root -- bash scripts/wsl_build_g7615av5_lite.sh
# Root is only used to apt-install build dependencies; compiling runs as your normal WSL user.
# Results go to firmware/lite/. Options (ZWRT_SRC, BUILD_DIR, ...): see wsl_build_common.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/wsl_build_common.sh"

build_lite() {
  cd "$BUILD_DIR"

  zwrt_patch_tree
  rm -rf "$BUILD_DIR/package/luci-theme-winbox"

  echo "[*] Staging custom rootfs overlay (files/ + files-lite/: tuning, FTTR slave on by default)"
  zwrt_stage_overlay files files-lite
  rm -rf "$BUILD_DIR/files/www/luci-static/resources/winbox"

  echo "[*] Updating & installing feeds"
  ./scripts/feeds update -a
  ./scripts/feeds install -a

  echo "[*] Configuring zte_g7615av5 Lite (1 MiB SquashFS block size)"
  cat > .config <<'EOC'
CONFIG_TARGET_zte=y
CONFIG_TARGET_zte_zx279133=y
CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615av5=y
# CONFIG_TARGET_ROOTFS_INITRAMFS is not set
CONFIG_TARGET_SQUASHFS_BLOCK_SIZE=1024
CONFIG_DEVEL=y
CONFIG_CCACHE=y

CONFIG_PACKAGE_luci-app-fwupdate=y
CONFIG_PACKAGE_luci-app-ttyd=y
CONFIG_PACKAGE_luci-i18n-ttyd-zh-cn=y
CONFIG_PACKAGE_luci-app-usteer=y
CONFIG_PACKAGE_luci-i18n-usteer-zh-cn=y
CONFIG_PACKAGE_zram-swap=y
CONFIG_PACKAGE_kmod-zram=y
CONFIG_PACKAGE_iperf3=y
CONFIG_PACKAGE_curl=y
CONFIG_PACKAGE_htop=y
CONFIG_PACKAGE_openssh-sftp-server=y
# Disabled on ZX279133: manual CPU frequency overrides can trigger bootloops (see #8)
# CONFIG_PACKAGE_cpufreq is not set
# CONFIG_PACKAGE_luci-app-cpufreq is not set
# CONFIG_PACKAGE_luci-i18n-cpufreq-zh-cn is not set
EOC
  zwrt_make_image
}

collect_lite() {
  zwrt_collect lite '*g7615av5*squashfs-sysupgrade.bin' zwrt-zte-zx279133-zte_g7615av5-lite-squashfs-sysupgrade.bin
  zwrt_collect lite '*g7615av5*.manifest'               zwrt-zte-zx279133-zte_g7615av5-lite.manifest
  zwrt_finish_collect lite
}

# CI sources this file and calls build_lite itself
[ "${BASH_SOURCE[0]}" != "$0" ] || zwrt_main build_g7615av5_lite.log build_lite collect_lite
