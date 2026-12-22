# shellcheck shell=bash
# Shared logic for wsl_build_g7615av5.sh (Stage-1 transit initramfs) and
# wsl_build_g7615av5_full.sh (Full edition, no iStore). Sourced by those scripts, not run directly.
#
# Mirrors .github/workflows/build-zwrt-g7615av5.yml so a local WSL/Linux build produces
# the same firmware as CI, straight from a fresh clone of this repo:
#   1. installs the apt build dependencies (needs root or sudo; skipped once present)
#   2. compiles as a NON-root user (OpenWrt refuses to build as root)
#   3. clones / updates the ZWRT source in a Linux-filesystem build dir:
#      inside the pinned monorepo, the firmware commit from
#      ../inputs.lock.json (locked, audit F10); floating branch/local tree
#      only with ZWRT_UNLOCKED=1, announced as a NON-LOCKED build
#   4. copies the images back into <this repo>/firmware/ with the canonical
#      names the flashing scripts expect, and regenerates sha256sums
#
# Optional environment overrides:
#   ZWRT_UNLOCKED=1   allow floating inputs (branch/local tree/env repo
#                     overrides); output is a NON-LOCKED build, not identical
#                     to a CI candidate. Required for every override below
#                     when ../inputs.lock.json exists.
#   ZWRT_SRC=/path    build from an existing local ZWRT tree (rsync'ed into BUILD_DIR)
#                     instead of cloning, e.g. ZWRT_SRC=/mnt/c/src/ZWRT-Mod
#   ZWRT_REPO=url     source git URL       (default https://github.com/vhu231/ZWRT-Mod.git)
#   ZWRT_BRANCH=name  source branch        (default next)
#   BUILD_USER=name   non-root user to compile as when started as root (default: auto)
#   BUILD_DIR=/path   build tree, must be on a Linux filesystem (default ~BUILD_USER/zwrt-build)
#   JOBS=N            parallel make jobs   (default: nproc)
#   SKIP_DEPS=1       don't check / install apt build dependencies

# Windows PATH entries leaked into WSL (spaces, parentheses) break the OpenWrt build.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export LANG="C.UTF-8"
export LC_ALL="C.UTF-8"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Remember which overrides the caller explicitly set, before defaults are
# applied: with a lockfile present they require ZWRT_UNLOCKED=1 (audit F10).
ZWRT_OVERRIDE_SET=""
for _v in ZWRT_REPO ZWRT_BRANCH ZWRT_SRC WINBOX_REPO WINBOX_SRC; do
  if [ -n "${!_v+x}" ]; then ZWRT_OVERRIDE_SET="$ZWRT_OVERRIDE_SET $_v"; fi
done
unset _v
ZWRT_UNLOCKED="${ZWRT_UNLOCKED:-0}"
ZWRT_REPO="${ZWRT_REPO:-https://github.com/vhu231/ZWRT-Mod.git}"
ZWRT_BRANCH="${ZWRT_BRANCH:-next}"
ZWRT_SRC="${ZWRT_SRC:-}"
WINBOX_REPO="${WINBOX_REPO:-https://github.com/LianZiZhou/luci-theme-winbox.git}"
WINBOX_SRC="${WINBOX_SRC:-}"
JOBS="${JOBS:-$(nproc)}"
# Marker inside .git/ proving BUILD_DIR is a clone this script manages (safe to reset).
ZWRT_MARKER=".git/zwrt-g7615av5-build"
ZWRT_OUT_SUBDIR="bin/targets/zte/zx279133"
export REPO_DIR ZWRT_REPO ZWRT_BRANCH ZWRT_SRC WINBOX_REPO WINBOX_SRC JOBS ZWRT_MARKER ZWRT_OUT_SUBDIR
export ZWRT_UNLOCKED

# P1/P2 (audit F10): when this toolkit lives inside the pinned source
# collection, inputs.lock.json one level up is the single source for
# external inputs. Default local builds follow the lockfile (firmware
# commit included); floating refs need explicit ZWRT_UNLOCKED=1 and are
# announced as NON-LOCKED. Without a lockfile (standalone toolkit clone)
# the historical floating behaviour remains, also announced.
ZWRT_LOCK_FILE="$REPO_DIR/../inputs.lock.json"
zwrt_lock_pin() {  # $1 = external_build_inputs key; prints commit or nothing
  # ZWRT_LOCK_FILE may be unset inside zwrt_as_builder's env -i; REPO_DIR is
  # always passed, so derive the path from it.
  local lock="${ZWRT_LOCK_FILE:-$REPO_DIR/../inputs.lock.json}"
  [ -f "$lock" ] || return 0
  python3 - "$lock" "$1" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1]))["external_build_inputs"][sys.argv[2]]["commit"])
except Exception:
    pass
PY
}
zwrt_lock_component() {  # $1 = components key, $2 = field; prints value or nothing
  local lock="${ZWRT_LOCK_FILE:-$REPO_DIR/../inputs.lock.json}"
  [ -f "$lock" ] || return 0
  python3 - "$lock" "$1" "$2" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1]))["components"][sys.argv[2]][sys.argv[3]])
except Exception:
    pass
PY
}
ZWRT_LOCKED_COMMIT=""
ZWRT_LOCKED_REPO=""
if [ -f "$ZWRT_LOCK_FILE" ]; then
  ZWRT_LOCKED_COMMIT="$(zwrt_lock_component firmware commit)"
  ZWRT_LOCKED_REPO="$(zwrt_lock_component firmware repo)"
  if [ -z "$ZWRT_LOCKED_COMMIT" ] || [ -z "$ZWRT_LOCKED_REPO" ]; then
    echo "[ERROR] $ZWRT_LOCK_FILE exists but components.firmware pin is unreadable; refusing to fall back to floating inputs." >&2
    exit 1
  fi
  if [ "$ZWRT_UNLOCKED" != "1" ] && [ -n "$ZWRT_OVERRIDE_SET" ]; then
    echo "[ERROR] Floating-input override(s) set:$ZWRT_OVERRIDE_SET" >&2
    echo "[ERROR] With inputs.lock.json present these need ZWRT_UNLOCKED=1 (NON-LOCKED build), or unset them for the locked build." >&2
    exit 1
  fi
fi
export ZWRT_LOCKED_COMMIT ZWRT_LOCKED_REPO
if [ -n "$ZWRT_LOCKED_COMMIT" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
  echo "[+] LOCKED local build: ZWRT source pinned to $ZWRT_LOCKED_REPO@$ZWRT_LOCKED_COMMIT"
  echo "[+] (inputs.lock.json components.firmware; external inputs pinned likewise)."
else
  echo "[!] ============================================================"
  echo "[!] NON-LOCKED local build: ZWRT source follows $ZWRT_REPO@$ZWRT_BRANCH (floating)"
  echo "[!] or a local tree; output is NOT identical to a CI candidate and"
  echo "[!] must not be treated as the locked firmware. Set no overrides"
  echo "[!] (and no ZWRT_UNLOCKED) inside the monorepo for the locked build."
  echo "[!] ============================================================"
fi

# Same package set as CI ("Install ZWRT build dependencies"), with virtual package names
# replaced by the real ones so the "already installed?" check is accurate.
ZWRT_DEPS=(
  ack antlr3 asciidoc autoconf automake autopoint binutils bison build-essential
  bzip2 ccache clang cmake cpio curl device-tree-compiler fastjar flex gawk gettext
  git libgnutls28-dev gperf haveged help2man intltool libelf-dev libglib2.0-dev
  libgmp-dev libltdl-dev libmpc-dev libmpfr-dev libncurses-dev libpython3-dev
  libreadline-dev libssl-dev libtool libyaml-dev lld llvm lrzsz
  ninja-build p7zip p7zip-full patch pkgconf python3 python3-pip python3-ply
  python3-docutils python3-pyelftools qemu-utils re2c rsync scons squashfs-tools
  subversion swig texinfo unzip vim wget xmlto xxd zlib1g-dev zstd file
)

zwrt_log() { printf '\n=== %s ===\n' "$*"; }
zwrt_die() { printf '\n[ERROR] %s\n' "$*" >&2; exit 1; }

zwrt_as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    zwrt_die "Root is needed to install build dependencies. Re-run as root, e.g. from PowerShell in the repo folder:
    wsl -u root -- bash scripts/$(basename "$0")
  or set SKIP_DEPS=1 if they are already installed."
  fi
}

zwrt_install_deps() {
  if [ "${SKIP_DEPS:-0}" = "1" ]; then
    echo "[*] SKIP_DEPS=1: not checking build dependencies."
    return
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    echo "[!] apt-get not found: install the OpenWrt build dependencies manually (see ZWRT_DEPS in $0)."
    return
  fi
  local pkgs=("${ZWRT_DEPS[@]}") missing=() avail=() p
  if [ "$(dpkg --print-architecture)" = "amd64" ]; then
    pkgs+=(gcc-multilib g++-multilib lib32gcc-s1 libc6-dev-i386)
  fi
  for p in "${pkgs[@]}"; do
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null)" = "installed" ] || missing+=("$p")
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "[+] All build dependencies are already installed."
    return
  fi
  zwrt_log "Installing ${#missing[@]} missing build dependencies"
  export DEBIAN_FRONTEND=noninteractive
  zwrt_as_root apt-get update -y
  for p in "${missing[@]}"; do
    if apt-cache show "$p" >/dev/null 2>&1; then avail+=("$p"); else echo "[!] Package not available on this distro, skipping: $p"; fi
  done
  if [ "${#avail[@]}" -gt 0 ]; then
    zwrt_as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y "${avail[@]}"
  fi
}

# Decide which non-root account compiles, and where.
zwrt_pick_build_user() {
  if [ "$(id -u)" -ne 0 ]; then
    BUILD_USER="$(id -un)"
  elif [ -z "${BUILD_USER:-}" ]; then
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
      BUILD_USER="$SUDO_USER"
    else
      # WSL's default account (normally uid 1000): lowest-uid login user with a real home.
      BUILD_USER="$(getent passwd | sort -t: -k3,3n \
        | awk -F: '$3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ { print $1 ":" $6 }' \
        | while IFS=: read -r u h; do if [ -d "$h" ]; then echo "$u"; break; fi; done)"
    fi
    if [ -z "$BUILD_USER" ]; then
      BUILD_USER="zwrt"
      echo "[*] No regular user found: creating build user '$BUILD_USER'."
      useradd -m -s /bin/bash "$BUILD_USER"
    fi
  fi
  getent passwd "$BUILD_USER" >/dev/null || zwrt_die "BUILD_USER '$BUILD_USER' does not exist."
  [ "$(id -u "$BUILD_USER")" -ne 0 ] || zwrt_die "BUILD_USER must not be root (OpenWrt refuses to build as root)."
  BUILD_HOME="$(getent passwd "$BUILD_USER" | cut -d: -f6)"
  BUILD_DIR="${BUILD_DIR:-$BUILD_HOME/zwrt-build}"
  case "$BUILD_DIR" in
    /mnt/[a-zA-Z]/*|/mnt/[a-zA-Z])
      zwrt_die "BUILD_DIR=$BUILD_DIR is on a Windows drive. OpenWrt needs a case-sensitive Linux filesystem: use a path under your WSL home (the default ~/zwrt-build)." ;;
  esac
  export BUILD_USER BUILD_HOME BUILD_DIR
  if [ "$(id -u)" -eq 0 ] && [ ! -e "$BUILD_DIR" ]; then
    mkdir -p "$BUILD_DIR" && chown "$BUILD_USER": "$BUILD_DIR"
  fi
  echo "[+] Build user: $BUILD_USER   Build dir: $BUILD_DIR   Jobs: $JOBS"
}

# Run the named shell functions as BUILD_USER inside BUILD_DIR. The function definitions
# are passed inline, so the build user never needs read access to this repo's checkout.
zwrt_as_builder() {
  local script
  script="set -euo pipefail; umask 022; $(declare -f); $(printf '%s; ' "$@")"
  if [ "$(id -u)" -ne 0 ]; then
    bash -c "$script"
    return
  fi
  local envs=(
    "HOME=$BUILD_HOME" "USER=$BUILD_USER" "LOGNAME=$BUILD_USER" "PATH=$PATH"
    "LANG=C.UTF-8" "LC_ALL=C.UTF-8"
    "REPO_DIR=$REPO_DIR" "BUILD_DIR=$BUILD_DIR" "JOBS=$JOBS" "ZWRT_SRC=$ZWRT_SRC" "ZWRT_REPO=$ZWRT_REPO"
    "WINBOX_SRC=$WINBOX_SRC" "WINBOX_REPO=$WINBOX_REPO"
    "ZWRT_BRANCH=$ZWRT_BRANCH" "ZWRT_MARKER=$ZWRT_MARKER" "ZWRT_OUT_SUBDIR=$ZWRT_OUT_SUBDIR"
    "ZWRT_UNLOCKED=$ZWRT_UNLOCKED" "ZWRT_LOCKED_COMMIT=$ZWRT_LOCKED_COMMIT"
    "ZWRT_LOCKED_REPO=$ZWRT_LOCKED_REPO"
  )
  if command -v runuser >/dev/null 2>&1; then
    (cd / && runuser -u "$BUILD_USER" -- env -i "${envs[@]}" bash -c "$script")
  else
    (cd / && su -s /bin/bash "$BUILD_USER" -c "$(printf '%q ' env -i "${envs[@]}" bash -c "$script")")
  fi
}

# --- runs as BUILD_USER ---------------------------------------------------------------
zwrt_prepare_source() {
  mkdir -p "$BUILD_DIR"
  if [ -n "$ZWRT_SRC" ]; then
    echo "[*] Syncing local ZWRT tree $ZWRT_SRC -> $BUILD_DIR"
    [ -f "$ZWRT_SRC/feeds.conf.default" ] || { echo "[ERROR] ZWRT_SRC=$ZWRT_SRC is not a ZWRT source tree." >&2; exit 1; }
    # Strip group/other write bits (Windows /mnt/* DrvFs presents NTFS files as 0777,
    # which causes rpcd-mod-ucode to reject world-writable plugins with S_IWOTH).
    rsync -a --delete --chmod=go-w \
      --exclude="/bin/" --exclude="/build_dir/" --exclude="/staging_dir/" --exclude="/tmp/" \
      --exclude="/dl/" --exclude="/feeds/" --exclude="/package/feeds/" --exclude="/.ccache/" \
      --exclude="/.config" --exclude="/.config.old" \
      --exclude="/private-key.pem" --exclude="/public-key.pem" \
      "${ZWRT_SRC%/}/" "$BUILD_DIR/"
    # Restore exact 0644/0755 modes from the git index so Windows DrvFs 0777 modes
    # never leak into packaged rootfs files (matching a native Linux git clone).
    if git -C "$BUILD_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      echo "[*] Restoring git-recorded file permissions in $BUILD_DIR"
      python3 - "$BUILD_DIR" <<'PY'
import os, subprocess, sys
from pathlib import Path

root = Path(sys.argv[1])
out = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "-s"])
fixed = 0
for rec in out.split(b"\0"):
    if not rec:
        continue
    meta, rel = rec.split(b"\t", 1)
    mode_s = meta.split(b" ", 1)[0]
    if mode_s == b"100644":
        want = 0o644
    elif mode_s == b"100755":
        want = 0o755
    else:
        continue
    p = root / os.fsdecode(rel)
    if p.is_file() and not p.is_symlink():
        cur = p.stat().st_mode & 0o7777
        if cur != want:
            os.chmod(p, want)
            fixed += 1
print(f"[+] Normalized git file modes on {fixed} file(s)")
PY
    fi
  elif [ -f "$BUILD_DIR/$ZWRT_MARKER" ]; then
    if [ -n "$ZWRT_LOCKED_COMMIT" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
      echo "[*] Updating $BUILD_DIR to locked $ZWRT_LOCKED_REPO@$ZWRT_LOCKED_COMMIT (keeping dl/, staging_dir/ and build_dir/ for a faster rebuild)"
      git -C "$BUILD_DIR" fetch --depth 1 "https://github.com/$ZWRT_LOCKED_REPO.git" "$ZWRT_LOCKED_COMMIT"
    else
      echo "[*] Updating $BUILD_DIR to $ZWRT_REPO@$ZWRT_BRANCH (NON-LOCKED, keeping dl/, staging_dir/ and build_dir/ for a faster rebuild)"
      git -C "$BUILD_DIR" fetch --depth 1 "$ZWRT_REPO" "$ZWRT_BRANCH"
    fi
    # Also reverts the previous run's edits (fs.mk fix, appended extra feeds, custom overlay).
    git -C "$BUILD_DIR" reset --hard FETCH_HEAD
    if [ -n "$ZWRT_LOCKED_COMMIT" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
      [ "$(git -C "$BUILD_DIR" rev-parse HEAD)" = "$ZWRT_LOCKED_COMMIT" ] || { echo "[ERROR] ZWRT source pin mismatch" >&2; exit 1; }
    fi
    git -C "$BUILD_DIR" clean -fd -e package/feeds package/
    rm -rf "$BUILD_DIR/files"
  elif [ -z "$(ls -A "$BUILD_DIR")" ]; then
    if [ -n "$ZWRT_LOCKED_COMMIT" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
      echo "[*] Fetching locked $ZWRT_LOCKED_REPO@$ZWRT_LOCKED_COMMIT into $BUILD_DIR"
      git init -q "$BUILD_DIR"
      git -C "$BUILD_DIR" remote add origin "https://github.com/$ZWRT_LOCKED_REPO.git"
      git -C "$BUILD_DIR" fetch -q --depth 1 origin "$ZWRT_LOCKED_COMMIT"
      git -C "$BUILD_DIR" checkout -q FETCH_HEAD
      [ "$(git -C "$BUILD_DIR" rev-parse HEAD)" = "$ZWRT_LOCKED_COMMIT" ] || { echo "[ERROR] ZWRT source pin mismatch" >&2; exit 1; }
    else
      echo "[*] Cloning $ZWRT_REPO@$ZWRT_BRANCH into $BUILD_DIR (NON-LOCKED)"
      git clone --depth 1 -b "$ZWRT_BRANCH" "$ZWRT_REPO" "$BUILD_DIR"
    fi
    touch "$BUILD_DIR/$ZWRT_MARKER"
  else
    cat >&2 <<EOF
[ERROR] $BUILD_DIR already exists but was not created by this script, so it will not be
        overwritten. Either:
          - build from that tree:        ZWRT_SRC=/path/to/your/ZWRT  (it is rsync'ed in), or
          - use another directory:       BUILD_DIR=\$HOME/zwrt-build-g7615av5, or
          - delete / rename $BUILD_DIR and run again.
EOF
    exit 1
  fi
  if git -C "$BUILD_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    echo "[+] ZWRT source: $(git -C "$BUILD_DIR" log -1 --format='%h %s (%cd)' --date=short)"
  fi

  # Link shared dl/ and .ccache/ across build directories when configured or present
  local sdl="${SHARED_DL_DIR:-}" scc="${SHARED_CCACHE_DIR:-}"
  if [ -z "$sdl" ] && [ -d "$HOME/zwrt-shared-dl" ]; then sdl="$HOME/zwrt-shared-dl"; fi
  if [ -z "$scc" ] && [ -d "$HOME/zwrt-shared-ccache" ]; then scc="$HOME/zwrt-shared-ccache"; fi
  if [ -n "$sdl" ]; then
    mkdir -p "$sdl"
    if [ -d "$BUILD_DIR/dl" ] && [ ! -L "$BUILD_DIR/dl" ]; then
      cp -rn "$BUILD_DIR/dl/." "$sdl/" 2>/dev/null || true
      rm -rf "$BUILD_DIR/dl"
    fi
    ln -snf "$sdl" "$BUILD_DIR/dl"
    echo "[+] Shared dl/ cache    : $BUILD_DIR/dl -> $sdl"
  fi
  if [ -n "$scc" ]; then
    mkdir -p "$scc"
    if [ -d "$BUILD_DIR/.ccache" ] && [ ! -L "$BUILD_DIR/.ccache" ]; then
      cp -rn "$BUILD_DIR/.ccache/." "$scc/" 2>/dev/null || true
      rm -rf "$BUILD_DIR/.ccache"
    fi
    ln -snf "$scc" "$BUILD_DIR/.ccache"
    CCACHE_DIR="$scc" ccache -M 10G >/dev/null 2>&1 || true
    echo "[+] Shared .ccache/ dir : $BUILD_DIR/.ccache -> $scc"
  fi
}

# --- shared by the Full and Lite editions, run as BUILD_USER inside BUILD_DIR ---------

# Upstream CVE updates and packaging fixes. Our own source changes (FTTR master/slave and
# the rest) are part of vhu231/ZWRT-Mod, so nothing is patched in for them here.
zwrt_patch_tree() {
  echo "[*] Applying upstream CVE package updates (busybox 1.38.0, dropbear >=2026.94, procd 2026-06-17, ppp 2.5.3, ethtool 7.1)"
  bash "$REPO_DIR/scripts/apply_upstream_cve_updates.sh" "$BUILD_DIR"

  echo "[*] Ensuring Linux 7.3.x kmod-fs-netfs / kmod-fs-cifs packaging"
  python3 - <<'PYFS'
from pathlib import Path
p = Path("package/kernel/linux/modules/fs.mk")
s = p.read_text()
if "+kmod-fs-netfs\nendef" not in s:
    s = s.replace("    +kmod-dnsresolver\nendef", "    +kmod-dnsresolver \\\n    +kmod-fs-netfs\nendef")
s = s.replace("FILES:=$(if $(K618),,$(LINUX_DIR)/fs/netfs/netfs.ko)", "FILES:=$(LINUX_DIR)/fs/netfs/netfs.ko")
s = s.replace("AUTOLOAD:=$(if $(K618),,$(call AutoLoad,28,netfs))", "AUTOLOAD:=$(call AutoLoad,28,netfs)")
p.write_text(s)
PYFS
}

# Merge one or more overlay directories of this repo into the rootfs overlay (files/).
zwrt_stage_overlay() {  # $@ = directories below REPO_DIR, later ones win
  local d
  rm -rf "$BUILD_DIR/files"
  mkdir -p "$BUILD_DIR/files"
  for d in "$@"; do
    [ ! -d "$REPO_DIR/$d" ] || cp -a "$REPO_DIR/$d/." "$BUILD_DIR/files/"
  done
  find "$BUILD_DIR/files" -type f -exec sed -i 's/\r$//' {} +
  find "$BUILD_DIR/files" -type d -exec chmod 0755 {} +
  find "$BUILD_DIR/files" -type f -exec chmod 0644 {} +
  if [ -d "$BUILD_DIR/files/etc/uci-defaults" ]; then
    find "$BUILD_DIR/files/etc/uci-defaults" -type f -exec chmod 0755 {} +
  fi
}

# Add the feed with luci-app-filetransfer / luci-app-argon-config.
zwrt_add_third_feed() {
  if ! grep -q '^src-git third ' feeds.conf.default; then
    local pin
    pin="$(zwrt_lock_pin openwrt-third)"
    if [ -n "$pin" ]; then
      echo "src-git third https://github.com/jjm2473/openwrt-third.git^$pin" >> feeds.conf.default
    elif [ -f "${ZWRT_LOCK_FILE:-$REPO_DIR/../inputs.lock.json}" ] && [ "$ZWRT_UNLOCKED" != "1" ]; then
      echo "[ERROR] inputs.lock.json present but openwrt-third pin unreadable; refusing floating ;main feed." >&2
      exit 1
    else
      echo "[!] WARNING: NON-LOCKED build; third feed follows floating ;main (audit F1/F10)" >&2
      echo 'src-git third https://github.com/jjm2473/openwrt-third.git;main' >> feeds.conf.default
    fi
  fi
}

# Build the sysupgrade image for the .config in place.
zwrt_make_image() {
  make defconfig
  rm -f "$ZWRT_OUT_SUBDIR"/*g7615av5*

  echo "[*] Downloading sources & building (-j$JOBS)"
  make download -j"$JOBS"
  bash "$REPO_DIR/scripts/apply_bootweb_support.sh" --with-userland "$BUILD_DIR"
  if compgen -G "staging_dir/toolchain-*/bin/*-gcc" >/dev/null; then
    (set +o pipefail; yes "" | make target/linux/compile -j"$JOBS") || make target/linux/compile -j"$JOBS" < /dev/null
  fi
  (set +o pipefail; yes "" | make -j"$JOBS") || make -j"$JOBS" < /dev/null
  # Audit M2: same product assertions as CI, when this toolkit lives
  # inside the source collection (standalone toolkit clones have no
  # scripts/ci and skip with a warning, never silently).
  if [ -f "$REPO_DIR/../scripts/ci/check_product.py" ]; then
    local _imgs=() _img
    mapfile -t _imgs < <(compgen -G "$BUILD_DIR/$ZWRT_OUT_SUBDIR/*g7615av5*squashfs-sysupgrade.bin" || true)
    [ "${#_imgs[@]}" -eq 1 ] || zwrt_die "expected exactly one sysupgrade image for product gate, found ${#_imgs[@]}"
    _img="${_imgs[0]}"
    python3 "$REPO_DIR/../scripts/ci/check_product.py" \
      --bootweb-tree "$BUILD_DIR" --image "$_img" \
      || zwrt_die "product gate failed (BootWeb support assertions)"
  else
    echo "[!] WARNING: scripts/ci/check_product.py not found; BootWeb product assertions skipped (standalone toolkit)"
  fi
}

# ---------------------------------------------------------------------------------------

# Copy one build output (glob, relative to the OpenWrt bin dir) to firmware/<subdir>/<name>.
zwrt_collect() {  # $1 = subdir (or . for flat firmware/), $2 = glob, $3 = canonical file name
  local sub="$1" out matches
  if [ "$sub" = "." ] || [ -z "$sub" ]; then
    out="$REPO_DIR/firmware"
  else
    out="$REPO_DIR/firmware/$sub"
  fi
  mapfile -t matches < <(compgen -G "$BUILD_DIR/$ZWRT_OUT_SUBDIR/$2" || true)
  [ "${#matches[@]}" -ge 1 ] || zwrt_die "Build finished but no '$2' was produced in $BUILD_DIR/$ZWRT_OUT_SUBDIR"
  [ "${#matches[@]}" -eq 1 ] || echo "[!] Several files match '$2', using ${matches[-1]##*/}"
  mkdir -p "$out"
  cp -f "${matches[-1]}" "$out/$3"
  echo "[+] ${out#$REPO_DIR/}/$3  <-  ${matches[-1]##*/}"
}

zwrt_finish_collect() {  # $1 = subdir (or . for flat firmware/)
  local sub="${1:-.}" out
  if [ "$sub" = "." ] || [ -z "$sub" ]; then
    out="$REPO_DIR/firmware"
  else
    out="$REPO_DIR/firmware/$sub"
  fi
  (cd "$out" && sha256sum zwrt-* > sha256sums)
  # Started as root on a Linux-filesystem checkout: hand the files back to the repo owner.
  if [ "$(id -u)" -eq 0 ]; then
    chown --reference="$REPO_DIR" "$out" "$out"/* 2>/dev/null || true
  fi
  ls -lh "$out"
}

# Common entry point: zwrt_main <log name> <builder function> <collect function>
zwrt_main() {
  local log_name="$1" build_fn="$2" collect_fn="$3"
  case "$(uname -s)" in
    Linux) ;;
    *) zwrt_die "Run this inside WSL (Debian/Ubuntu) or Linux, not $(uname -s). From PowerShell in the repo folder:
    wsl -u root -- bash scripts/$(basename "$0")" ;;
  esac
  LOG="$REPO_DIR/$log_name"
  : > "$LOG"
  exec > >(tee -a "$LOG") 2>&1
  trap 'rc=$?; [ "$rc" -eq 0 ] || printf "\n[ERROR] Build failed (exit %s). Full log: %s\n" "$rc" "$LOG" >&2' EXIT
  echo "[*] Repo: $REPO_DIR   Log: $LOG"

  zwrt_log "[1/4] Build dependencies"
  zwrt_install_deps
  zwrt_pick_build_user

  local lock_file="$BUILD_HOME/.zwrt-build.lock"
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$lock_file"
    if ! flock -n 9; then
      echo "[*] Another build is currently using $BUILD_DIR; waiting for lock $lock_file ..."
      flock 9
    fi
  fi

  zwrt_log "[2/4] ZWRT source"
  zwrt_as_builder zwrt_prepare_source

  zwrt_log "[3/4] Configure & build (this takes a while; first build downloads several GB)"
  zwrt_as_builder "$build_fn"

  zwrt_log "[4/4] Copying images into firmware/"
  "$collect_fn"
  zwrt_log "BUILD COMPLETE"
}
