#!/usr/bin/env bash
# Build ZWRT for ZTE ZXHN G7615AV5 from source: Full edition (FTTR master, no iStore).
# Same recipe as the "Build Stage 2" step of .github/workflows/build-zwrt-g7615av5.yml.
# Only sysupgrade.bin is built; Stage 1 flashing uses the compact transit initramfs.itb.
#
# Usage (PowerShell, in the folder where you cloned this repo):
#   wsl -u root -- bash scripts/wsl_build_g7615av5_full.sh
# Root is only used to apt-install build dependencies; compiling runs as your normal WSL user.
# Results go to firmware/. Options (ZWRT_SRC, BUILD_DIR, ...): see wsl_build_common.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/wsl_build_common.sh"

build_full() {
  cd "$BUILD_DIR"

  zwrt_patch_tree

  echo "[*] Installing luci-theme-winbox package (registered in LuCI, NOT set as default theme)"
  local wb_src="${WINBOX_SRC:-}"
  # A neighbouring local winbox checkout silently outranking the lockfile
  # pin was audit F10: local sync is a NON-LOCKED input, opt-in only.
  if [ -z "$wb_src" ] && [ "$ZWRT_UNLOCKED" = "1" ]; then
    for cand in "$REPO_DIR/../luci-theme-winbox" "${ZWRT_SRC:+$ZWRT_SRC/../luci-theme-winbox}"; do
      if [ -n "$cand" ] && [ -f "$cand/Makefile" ]; then
        wb_src="$cand"
        break
      fi
    done
  fi
  rm -rf "$BUILD_DIR/package/luci-theme-winbox"
  mkdir -p "$BUILD_DIR/package/luci-theme-winbox"
  if [ -n "$wb_src" ] && [ -f "$wb_src/Makefile" ]; then
    echo "[!] NON-LOCKED: syncing local luci-theme-winbox from $wb_src (not the lockfile pin)"
    rsync -a --chmod=go-w \
      --exclude="/.git/" --exclude="/.github/" --exclude="/.re/" \
      --exclude="/dist/" --exclude="/docs/" --exclude="/screenshots/" --exclude="/tools/" \
      "${wb_src%/}/" "$BUILD_DIR/package/luci-theme-winbox/"
  else
    local wb_pin
    wb_pin="$(zwrt_lock_pin luci-theme-winbox)"
    if [ -n "$wb_pin" ]; then
      echo "[*] Fetching luci-theme-winbox at locked pin $wb_pin"
      git init -q "$BUILD_DIR/package/luci-theme-winbox"
      git -C "$BUILD_DIR/package/luci-theme-winbox" remote add origin "$WINBOX_REPO"
      git -C "$BUILD_DIR/package/luci-theme-winbox" fetch -q --depth 1 origin "$wb_pin"
      git -C "$BUILD_DIR/package/luci-theme-winbox" checkout -q FETCH_HEAD
      [ "$(git -C "$BUILD_DIR/package/luci-theme-winbox" rev-parse HEAD)" = "$wb_pin" ] || { echo "[ERROR] winbox pin mismatch" >&2; exit 1; }
    elif [ -f "${ZWRT_LOCK_FILE:-$REPO_DIR/../inputs.lock.json}" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
      echo "[ERROR] inputs.lock.json present but luci-theme-winbox pin unreadable; refusing floating HEAD clone." >&2
      exit 1
    else
      echo "[!] WARNING: NON-LOCKED build; cloning luci-theme-winbox HEAD (floating, audit F1/F10)" >&2
      git clone --depth 1 "$WINBOX_REPO" "$BUILD_DIR/package/luci-theme-winbox"
    fi
    rm -rf "$BUILD_DIR/package/luci-theme-winbox/.git" "$BUILD_DIR/package/luci-theme-winbox/screenshots" "$BUILD_DIR/package/luci-theme-winbox/.re"
  fi
  # Keep WinBox available as an optional theme without hijacking luci.main.mediaurlbase
  cat > "$BUILD_DIR/package/luci-theme-winbox/root/etc/uci-defaults/30_luci-theme-winbox" <<'WBEOF'
#!/bin/sh

if [ "$(uci -q get luci.themes.WinBox)" != "/luci-static/winbox" ]; then
	uci set luci.themes.WinBox=/luci-static/winbox
	uci commit luci
fi

exit 0
WBEOF
  find "$BUILD_DIR/package/luci-theme-winbox" -type d -exec chmod 0755 {} +
  find "$BUILD_DIR/package/luci-theme-winbox" -type f -exec chmod 0644 {} +
  find "$BUILD_DIR/package/luci-theme-winbox" -path "*/etc/uci-defaults/*" -type f -exec chmod 0755 {} +

  echo "[*] Staging custom rootfs overlay (files/ + files-full/: tuning, FTTR master on by default)"
  zwrt_stage_overlay files files-full

  echo "[*] Adding extension feed for luci-app-filetransfer & luci-app-argon-config (no iStore feed)"
  zwrt_add_third_feed
  echo "[*] Updating & installing feeds"
  ./scripts/feeds update -a

  echo "[*] Upgrading luci-app-openvpn-server to 3.0.1-r4 (LuCI 25.12 JS, APK-compatible, non-blocking PKI)"
  local ovpn_luci_cache="/tmp/lede_luci_ovpn"
  local ovpn_pin
  ovpn_pin="$(zwrt_lock_pin coolsnowwolf-luci)"
  if [ -n "$ovpn_pin" ]; then
    # Cache is valid only at the locked commit; never reuse a stale clone.
    if [ "$(git -C "$ovpn_luci_cache" rev-parse HEAD 2>/dev/null || true)" != "$ovpn_pin" ]; then
      rm -rf "$ovpn_luci_cache"
      git init -q "$ovpn_luci_cache"
      git -C "$ovpn_luci_cache" remote add origin https://github.com/coolsnowwolf/luci.git
      git -C "$ovpn_luci_cache" fetch -q --depth 1 --filter=blob:none origin "$ovpn_pin"
      git -C "$ovpn_luci_cache" sparse-checkout set applications/luci-app-openvpn-server
      git -C "$ovpn_luci_cache" checkout -q FETCH_HEAD
      [ "$(git -C "$ovpn_luci_cache" rev-parse HEAD)" = "$ovpn_pin" ] || { echo "[ERROR] openvpn pin mismatch" >&2; exit 1; }
    fi
  elif [ -f "${ZWRT_LOCK_FILE:-$REPO_DIR/../inputs.lock.json}" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
    echo "[ERROR] inputs.lock.json present but coolsnowwolf-luci pin unreadable; refusing floating branch." >&2
    exit 1
  elif [ ! -d "$ovpn_luci_cache/.git" ]; then
    echo "[!] WARNING: NON-LOCKED build; openvpn from floating branch openwrt-25.12 (audit F1/F10)" >&2
    rm -rf "$ovpn_luci_cache"
    git clone --depth 1 --no-checkout --filter=blob:none --sparse -b openwrt-25.12 https://github.com/coolsnowwolf/luci.git "$ovpn_luci_cache"
    git -C "$ovpn_luci_cache" sparse-checkout set applications/luci-app-openvpn-server
    git -C "$ovpn_luci_cache" checkout -q
  fi
  rm -rf feeds/luci/applications/luci-app-openvpn-server
  cp -a "$ovpn_luci_cache/applications/luci-app-openvpn-server" feeds/luci/applications/luci-app-openvpn-server
  chmod -R a+rX,go-w feeds/luci/applications/luci-app-openvpn-server
  rm -f bin/packages/*/luci/luci-app-openvpn-server*.apk bin/packages/*/luci/luci-i18n-openvpn-server*.apk
  rm -rf build_dir/target-*/luci-app-openvpn-server*

  ./scripts/feeds update -i luci
  ./scripts/feeds install -a

  echo "[*] Configuring zte_g7615av5 Full (no iStore, 1 MiB SquashFS block size)"
  cat > .config <<'EOF'
CONFIG_TARGET_zte=y
CONFIG_TARGET_zte_zx279133=y
CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615av5=y
# Transit initramfs.itb is built separately by wsl_build_g7615av5.sh
# CONFIG_TARGET_ROOTFS_INITRAMFS is not set
CONFIG_TARGET_SQUASHFS_BLOCK_SIZE=1024
CONFIG_DEVEL=y
CONFIG_CCACHE=y

# Theme & storage/NAS/sharing LuCI apps (no iStore; WinBox bundled as non-default theme)
CONFIG_PACKAGE_luci-theme-argon=y
CONFIG_PACKAGE_luci-app-argon-config=y
CONFIG_PACKAGE_luci-i18n-argon-config-zh-cn=y
CONFIG_PACKAGE_luci-theme-winbox=y
CONFIG_PACKAGE_luci-theme-winbox-legacy=y
CONFIG_PACKAGE_luci-theme-winbox-addon-zwrt=y
CONFIG_PACKAGE_luci-theme-winbox-addon-lede=y
CONFIG_PACKAGE_luci-app-diskman=y
CONFIG_PACKAGE_luci-i18n-diskman-zh-cn=y
CONFIG_PACKAGE_luci-app-filetransfer=y
CONFIG_PACKAGE_luci-i18n-filetransfer-zh-cn=y
CONFIG_PACKAGE_luci-app-samba4=y
CONFIG_PACKAGE_luci-i18n-samba4-zh-cn=y
CONFIG_PACKAGE_luci-app-cifs-mount=y
CONFIG_PACKAGE_luci-i18n-cifs-mount-zh-cn=y
CONFIG_PACKAGE_luci-app-vsftpd=y
CONFIG_PACKAGE_luci-i18n-vsftpd-zh-cn=y
CONFIG_PACKAGE_vsftpd=y
CONFIG_PACKAGE_luci-compat=y
CONFIG_PACKAGE_luci-lib-ipkg=y
CONFIG_PACKAGE_luci-ssl-openssl=y

# ZWRT built-in, router, VPN & utility LuCI apps
CONFIG_PACKAGE_luci-app-zte-iptv=y
CONFIG_PACKAGE_luci-i18n-zte-iptv-zh-cn=y
CONFIG_PACKAGE_luci-app-prism=y
CONFIG_PACKAGE_luci-app-flowproxy=y
CONFIG_PACKAGE_luci-app-fwupdate=y
CONFIG_PACKAGE_luci-app-ttyd=y
CONFIG_PACKAGE_luci-i18n-ttyd-zh-cn=y
CONFIG_PACKAGE_luci-app-ddns=y
CONFIG_PACKAGE_luci-i18n-ddns-zh-cn=y
CONFIG_PACKAGE_ddns-scripts-services=y
CONFIG_PACKAGE_luci-app-upnp=y
CONFIG_PACKAGE_luci-i18n-upnp-zh-cn=y
CONFIG_PACKAGE_luci-app-wol=y
CONFIG_PACKAGE_luci-i18n-wol-zh-cn=y
CONFIG_PACKAGE_luci-app-usteer=y
CONFIG_PACKAGE_luci-i18n-usteer-zh-cn=y
CONFIG_PACKAGE_luci-app-zte-audit=y
CONFIG_PACKAGE_luci-app-lumen=y
# Disabled on ZX279133: manual CPU frequency overrides can trigger bootloops (see #8)
# CONFIG_PACKAGE_cpufreq is not set
# CONFIG_PACKAGE_luci-app-cpufreq is not set
# CONFIG_PACKAGE_luci-i18n-cpufreq-zh-cn is not set
CONFIG_PACKAGE_luci-app-ramfree=y
CONFIG_PACKAGE_luci-i18n-ramfree-zh-cn=y
CONFIG_PACKAGE_luci-app-vlmcsd=y
CONFIG_PACKAGE_luci-i18n-vlmcsd-zh-cn=y
CONFIG_PACKAGE_vlmcsd=y
# OpenVPN Server (NOTE: do NOT select kmod-tun or ovpn-backports DCO; ZWRT kmod-npu-tun PROVIDES kmod-tun with NPU XDP acceleration, and out-of-tree ovpn-backports breaks on Linux 7.3.9)
CONFIG_PACKAGE_luci-app-openvpn-server=y
CONFIG_PACKAGE_luci-i18n-openvpn-server-zh-cn=y
CONFIG_PACKAGE_openvpn-openssl=y
# CONFIG_OPENVPN_openssl_ENABLE_DCO is not set
CONFIG_PACKAGE_openvpn-easy-rsa=y
CONFIG_PACKAGE_kmod-crypto-chacha20poly1305=y

# Memory & diagnostics
CONFIG_PACKAGE_zram-swap=y
CONFIG_PACKAGE_kmod-zram=y
CONFIG_PACKAGE_kmod-inet-diag=y
CONFIG_PACKAGE_kmod-tcp-bbr=y
CONFIG_PACKAGE_ucode-mod-socket=y
CONFIG_PACKAGE_ss=y

# USB storage & filesystems (G7615AV5 has dual USB)
CONFIG_PACKAGE_kmod-usb-storage=y
CONFIG_PACKAGE_kmod-usb-storage-extras=y
CONFIG_PACKAGE_kmod-usb-storage-uas=y
CONFIG_PACKAGE_kmod-fs-ext4=y
CONFIG_PACKAGE_kmod-fs-exfat=y
CONFIG_PACKAGE_kmod-fs-ntfs3=y
CONFIG_PACKAGE_kmod-fs-vfat=y
CONFIG_PACKAGE_kmod-fs-cifs=y
CONFIG_PACKAGE_ntfs3-mount=y
CONFIG_PACKAGE_automount=y
CONFIG_PACKAGE_autosamba=y

# CLI utilities
CONFIG_PACKAGE_bash=y
CONFIG_PACKAGE_unzip=y
CONFIG_PACKAGE_coreutils-timeout=y
CONFIG_PACKAGE_curl=y
CONFIG_PACKAGE_htop=y
CONFIG_PACKAGE_iperf3=y
CONFIG_PACKAGE_openssh-sftp-server=y
CONFIG_PACKAGE_nano=y
CONFIG_PACKAGE_lsblk=y
CONFIG_PACKAGE_blkid=y
EOF
  zwrt_make_image
}

collect_full() {
  zwrt_collect . '*g7615av5*squashfs-sysupgrade.bin' zwrt-zte-zx279133-zte_g7615av5-squashfs-sysupgrade.bin
  zwrt_collect . '*g7615av5*.manifest'               zwrt-zte-zx279133-zte_g7615av5.manifest
  zwrt_finish_collect .
}

zwrt_main build_g7615av5_full.log build_full collect_full
