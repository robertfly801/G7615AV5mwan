#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Single source of truth for ZTE flash-layout classification.
#
# Root cause this replaces (audit C1/C3/H7): destructive decisions
# (ubiformat in preinit, kernel-MTD writes in sysupgrade, OEM boot in
# zte-boot) were keyed on board_name patches or on whichever partition
# name happened to survive a runtime FDT patch. A board that was not
# patched in fell through to the destructive path.
#
# Rule: classify by layout *properties* -- MTD geometry (offset/size)
# plus the UBI volume set actually present. Anything that does not
# match a known row is "unknown" and fail-closed: no formatting, no
# kernel-MTD write, no OEM boot.
#
# Geometry table (offset size, bytes, decimal in /proc/mtd hex):
#   bootweb-185 : ubi 0x4700000+0xb900000, kernel+rootfs as UBI volumes,
#                 overlaps stock kernel2/osgi/plugin_data (oem unsafe)
#   legacy-217  : ubi 0x2700000+0xd900000, kernel MTD 16MiB@0x1700000
#                 (G7615AV5/G7715V5/F7615MV30 DTS geometry)
#   g100-464    : ubi 0x2c00000+0x1d000000, kernel MTD@0x1c00000,
#                 overlaps stock partitions until installed
#   shared-*    : other DTS geometries where ubi holds rootfs volume
#   dedicated-* : ubi holds only rootfs_data (SG350H class); the only
#                 geometries where formatting an unattachable ubi MTD
#                 is permitted, because no kernel/rootfs can live there
# Keep this table in sync with the DTS partition tables under
# files/arch/arm64/boot/dts/zte/ and with toolkit/tools/zte_boot.c +
# toolkit/scripts/flash_g7615av5.py (scripts/ci/check_layout_sync.py
# cross-checks the three copies).

# zte_layout_classify_ubi <offset_hex> <size_hex>
# Echoes layout id for a ubi MTD geometry, or "unknown".
zte_layout_classify_ubi() {
	case "$1:$2" in
	4700000:b900000) echo "bootweb-185" ;;
	2700000:d900000) echo "legacy-217" ;;
	2c00000:1d000000) echo "g100-464" ;;
	1700000:e900000) echo "shared-f7005mv3" ;;
	1600000:6a00000) echo "shared-sr1010max" ;;
	2700000:d800000) echo "shared-216" ;;
	1900000:e600000) echo "shared-f7015tv3" ;;
	2000000:e000000) echo "shared-d849n" ;;
	3f00000:c000000) echo "shared-hx5fm1pro" ;;
	# dedicated-overlay geometries: ubi carries rootfs_data only.
	# (reg values are relative to a parent partition on these boards;
	# offset is therefore not a discriminator, size is.)
	*:d300000) echo "dedicated-211" ;;
	*:c400000) echo "dedicated-196" ;;
	*:b900000) echo "dedicated-185" ;;
	*:b960000) echo "dedicated-185b" ;;
	*:e000000) echo "dedicated-224" ;;
	*:e600000) echo "dedicated-230" ;;
	*) echo "unknown" ;;
	esac
}

# zte_mtd_info <name> : echoes "<idx> <offset_hex> <size_hex>" or empty.
zte_mtd_info() {
	local want="$1" idx size erasesize name off
	while read -r idx size erasesize name; do
		idx="${idx%:}"; idx="${idx#mtd}"
		name="${name%\"}"; name="${name#\"}"
		[ "$name" = "$want" ] || continue
		off="$(cat "/sys/class/mtd/mtd${idx}/offset" 2>/dev/null)"
		case "$off" in ''|*[!0-9]*) off=0 ;; esac
		printf '%s %x %s\n' "$idx" "$off" "$size"
		return 0
	done < /proc/mtd
	return 1
}

# zte_ubi_volumes <ubidev> : echoes space-separated volume names.
zte_ubi_volumes() {
	local f
	for f in "/sys/class/ubi/$1"_*/name; do
		[ -r "$f" ] && cat "$f" 2>/dev/null
	done
}

# zte_layout_probe
# Sets: ZTE_LAYOUT_ID ZTE_UBI_MTD ZTE_UBI_OFFSET ZTE_UBI_SIZE
#       ZTE_HAS_KERNEL_VOL ZTE_HAS_ROOTFS_VOL ZTE_HAS_KERNEL_MTD
#       ZTE_KERNEL_MTD_OFFSET ZTE_DESTRUCTIVE_OK ZTE_OEM_SAFE
# ZTE_DESTRUCTIVE_OK=1 only for dedicated-overlay layouts.
# ZTE_OEM_SAFE=1 only when no ubi MTD exists at all (stock partition
# table restored); any ubi geometry overlapping stock data is unsafe,
# and unknown geometry is unsafe (fail-closed).
zte_layout_probe() {
	local info idx off size vols v
	ZTE_LAYOUT_ID="unknown"
	ZTE_UBI_MTD=""; ZTE_UBI_OFFSET=""; ZTE_UBI_SIZE=""
	ZTE_HAS_KERNEL_VOL=0; ZTE_HAS_ROOTFS_VOL=0
	ZTE_HAS_KERNEL_MTD=0; ZTE_KERNEL_MTD_OFFSET=""
	ZTE_DESTRUCTIVE_OK=0; ZTE_OEM_SAFE=0

	info="$(zte_mtd_info kernel)" && {
		ZTE_HAS_KERNEL_MTD=1
		ZTE_KERNEL_MTD_OFFSET="$(echo "$info" | cut -d' ' -f2)"
	}

	info="$(zte_mtd_info ubi)" || {
		# No ubi MTD: either stock layout or dual-UBI (rootfs +
		# rootfs_data MTDs). OEM boot cannot destroy a UBI overlay
		# that does not exist.
		if zte_mtd_info kernel1 >/dev/null && ! zte_mtd_info rootfs_data >/dev/null; then
			ZTE_LAYOUT_ID="stock"
			ZTE_OEM_SAFE=1
		else
			ZTE_LAYOUT_ID="dual-ubi"
		fi
		return 0
	}
	idx="$(echo "$info" | cut -d' ' -f1)"
	off="$(echo "$info" | cut -d' ' -f2)"
	size="$(echo "$info" | cut -d' ' -f3)"
	ZTE_UBI_MTD="$idx"; ZTE_UBI_OFFSET="$off"; ZTE_UBI_SIZE="$size"
	ZTE_LAYOUT_ID="$(zte_layout_classify_ubi "$off" "$size")"

	vols="$(zte_ubi_volumes "ubi0")"
	for v in $vols; do
		case "$v" in
			kernel) ZTE_HAS_KERNEL_VOL=1 ;;
			rootfs) ZTE_HAS_ROOTFS_VOL=1 ;;
		esac
	done
	# Volume set overrides geometry: a kernel/rootfs volume inside ubi
	# means shared layout regardless of what the table said.
	if [ "$ZTE_HAS_KERNEL_VOL" = 1 ] || [ "$ZTE_HAS_ROOTFS_VOL" = 1 ]; then
		case "$ZTE_LAYOUT_ID" in
			dedicated-*|unknown) ZTE_LAYOUT_ID="shared-volumes" ;;
		esac
	fi
	case "$ZTE_LAYOUT_ID" in
		dedicated-*)
			[ "$ZTE_HAS_KERNEL_VOL" = 0 ] && [ "$ZTE_HAS_ROOTFS_VOL" = 0 ] &&
				ZTE_DESTRUCTIVE_OK=1
			;;
	esac
	return 0
}
