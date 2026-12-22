# SPDX-License-Identifier: MIT
# Sysupgrade / backup conffiles guard for luci-app-prism.
# Sourced automatically by /sbin/sysupgrade via `include /lib/upgrade`.
# Keeps slim UPX cores (Mihomo / sing-box), font-stripped UI, geoip.metadb / .srs,
# and YAML/JSON profiles while dropping caches, providers, embedded fonts, legacy
# GeoIP.dat, and oversized or redundant binaries that could overflow small flash.

prism_upgrade_file_size() {
	local f="${1:-}" sz=""
	[ -f "$f" ] || { printf '0\n'; return 0; }
	if command -v stat >/dev/null 2>&1; then
		sz="$(stat -L -c %s -- "$f" 2>/dev/null || true)"
	fi
	case "$sz" in
		''|*[!0-9]*)
			sz="$(LC_ALL=C ls -Lln -- "$f" 2>/dev/null | awk 'NR == 1 { print $5; exit }' || true)"
			;;
	esac
	case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
	printf '%s\n' "$sz"
}

prism_upgrade_profiles_use_geosite() {
	local root_pfx="$1" storage_dir="$2" active_profile="$3" f
	if [ -n "$active_profile" ] && [ -s "${root_pfx}${active_profile}" ]; then
		if grep -v '^[[:space:]]*#' "${root_pfx}${active_profile}" 2>/dev/null | grep -Eiq '(geosite:|geosite,)'; then
			return 0
		fi
	fi
	for f in "${root_pfx}${storage_dir}/profiles"/*.yaml "${root_pfx}${storage_dir}/profiles"/*.yml; do
		[ -s "$f" ] || continue
		if grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -Eiq '(geosite:|geosite,)'; then
			return 0
		fi
	done
	return 1
}

prism_filter_conffiles() {
	local conffiles="$1"
	[ -n "$conffiles" ] && [ -f "$conffiles" ] || return 0

	local root_pfx="${PRISM_UPGRADE_ROOT:-}"
	local rom_core="${PRISM_UPGRADE_ROM_CORE:-/rom/usr/bin/mihomo}"
	local rom_sb_core="${PRISM_UPGRADE_ROM_SB_CORE:-/rom/usr/bin/sing-box}"
	local proc_mtd="${PRISM_UPGRADE_PROC_MTD:-/proc/mtd}"
	local max_core_bytes="${PRISM_UPGRADE_MAX_CORE_BYTES:-}"
	local max_mmdb_bytes=8388608
	local max_geosite_bytes=10485760

	local storage_dir="${PRISM_UPGRADE_STORAGE:-}"
	local core_path="${PRISM_UPGRADE_CORE_PATH:-}"
	local sb_core_path="${PRISM_UPGRADE_SB_CORE_PATH:-}"
	local active_profile="${PRISM_UPGRADE_ACTIVE_PROFILE:-}"
	local sb_profile="${PRISM_UPGRADE_SB_PROFILE:-}"

	if command -v uci >/dev/null 2>&1; then
		[ -n "$storage_dir" ] || storage_dir="$(uci -q get prism.config.storage_dir 2>/dev/null || true)"
		[ -n "$core_path" ] || core_path="$(uci -q get prism.config.core_path 2>/dev/null || true)"
		[ -n "$sb_core_path" ] || sb_core_path="$(uci -q get prism.config.singbox_core_path 2>/dev/null || true)"
		[ -n "$active_profile" ] || active_profile="$(uci -q get prism.config.active_profile 2>/dev/null || true)"
		[ -n "$sb_profile" ] || sb_profile="$(uci -q get prism.config.active_profile_singbox 2>/dev/null || true)"
	fi

	storage_dir="${storage_dir:-/etc/prism}"
	storage_dir="/${storage_dir#/}"
	storage_dir="${storage_dir%/}"
	[ -n "$storage_dir" ] || storage_dir="/etc/prism"

	# Uncompressed slim sing-box ELF is ~25.6 MiB (demand-paged to save ~12-14 MiB RAM).
	# Raise the default sysupgrade cap from 20 MiB to 32 MiB on >=64 MiB /overlay boards,
	# while keeping the conservative 20 MiB cap on small-flash routers.
	if [ -z "$max_core_bytes" ]; then
		local ov_total_kb=""
		if [ -d "${root_pfx}/overlay" ]; then
			ov_total_kb="$(df -Pk "${root_pfx}/overlay" 2>/dev/null | awk 'NR==2 { print $2 }' || true)"
		fi
		case "$ov_total_kb" in
			''|*[!0-9]*)
				ov_total_kb="$(df -Pk "${root_pfx}${storage_dir}" 2>/dev/null | awk 'NR==2 { print $2 }' || true)"
				;;
		esac
		case "$ov_total_kb" in
			''|*[!0-9]*) max_core_bytes=20971520 ;;
			*)
				if [ "$ov_total_kb" -ge 65536 ]; then
					max_core_bytes=33554432
				else
					max_core_bytes=20971520
				fi
				;;
		esac
	fi

	core_path="${core_path:-${storage_dir}/core/mihomo}"
	core_path="/${core_path#/}"
	sb_core_path="${sb_core_path:-${storage_dir}/core/sing-box}"
	sb_core_path="/${sb_core_path#/}"

	local p_item c_item
	for p_item in "$active_profile" "$sb_profile"; do
		if [ -n "$p_item" ]; then
			p_item="/${p_item#/}"
			if [ -f "${root_pfx}${p_item}" ] || [ -L "${root_pfx}${p_item}" ]; then
				printf '%s\n' "$p_item" >> "$conffiles"
			fi
		fi
	done
	for c_item in "$core_path" "$sb_core_path"; do
		if [ -n "$c_item" ]; then
			c_item="/${c_item#/}"
			case "$c_item" in
				/tmp/*|/var/*) continue ;;
			esac
			if [ -f "${root_pfx}${c_item}" ] || [ -L "${root_pfx}${c_item}" ]; then
				printf '%s\n' "$c_item" >> "$conffiles"
			fi
		fi
	done

	local has_rom_core=0 has_rom_sb_core=0 has_small_plugin_mtd=0 uses_geosite=0 has_geoip_metadb=0
	[ -x "$rom_core" ] && has_rom_core=1
	[ -x "$rom_sb_core" ] && has_rom_sb_core=1
	grep -q '"Plugin"' "$proc_mtd" 2>/dev/null && has_small_plugin_mtd=1
	prism_upgrade_profiles_use_geosite "$root_pfx" "$storage_dir" "$active_profile" && uses_geosite=1
	[ -s "${root_pfx}${storage_dir}/geodata/geoip.metadb" ] && has_geoip_metadb=1

	local tmp="${conffiles}.prism.$$"
	local line norm rel rel_lc base_lc real_f link_tgt sz
	: > "$tmp"

	sort -u "$conffiles" | while IFS= read -r line; do
		[ -n "$line" ] || continue
		norm="/${line#/}"
		real_f="${root_pfx}${norm}"

		# Guard active Mihomo / sing-box core binaries and anything under $storage_dir/core/
		case "$norm" in
			"${core_path}"|"${sb_core_path}"|"${storage_dir}/core/"*)
				if [ "$norm" = "$core_path" ] || [ "$norm" = "${storage_dir}/core/mihomo" ]; then
					[ "$has_rom_core" -eq 0 ] || continue
				elif [ "$norm" = "$sb_core_path" ] || [ "$norm" = "${storage_dir}/core/sing-box" ]; then
					[ "$has_rom_sb_core" -eq 0 ] || continue
				else
					continue
				fi
				[ "$has_small_plugin_mtd" -eq 0 ] || continue
				if [ -L "$real_f" ]; then
					link_tgt="$(readlink "$real_f" 2>/dev/null || true)"
					case "$link_tgt" in
						/tmp/*|/var/*) continue ;;
					esac
				fi
				sz="$(prism_upgrade_file_size "$real_f")"
				[ "$sz" -gt 0 ] && [ "$sz" -le "$max_core_bytes" ] || continue
				printf '%s\n' "$line" >> "$tmp"
				continue
				;;
		esac

		case "$norm" in
			"${storage_dir}/"*)
				rel="${norm#${storage_dir}/}"
				rel_lc="$(printf '%s' "$rel" | tr 'A-Z' 'a-z')"
				base_lc="${rel_lc##*/}"

				case "$rel_lc" in
					store/*|*/cache.db|*/cache.db-*|cache.db|cache.db-*|*/cache-singbox.db|*/cache-singbox.db-*|cache-singbox.db|cache-singbox.db-*)
						continue
						;;
					providers/*|*/providers/*|rule_providers/*|*/rule_providers/*|proxy_providers/*|*/proxy_providers/*)
						continue
						;;
				esac

				case "$base_lc" in
					*.tmp|*.tmp.*|*.bak|*.old|*.part|.prism_core*|.ds_store)
						continue
						;;
				esac

				case "$rel_lc" in
					ui/*)
						case "$base_lc" in
							*.woff2|*.woff|*.ttf|*.otf) continue ;;
						esac
						;;
					geodata/*)
						case "$base_lc" in
							geoip.metadb|country.mmdb|geoip.db|*.srs)
								sz="$(prism_upgrade_file_size "$real_f")"
								[ "$sz" -gt 0 ] && [ "$sz" -le "$max_mmdb_bytes" ] || continue
								;;
							geoip.dat)
								[ "$has_geoip_metadb" -eq 0 ] || continue
								sz="$(prism_upgrade_file_size "$real_f")"
								[ "$sz" -gt 0 ] && [ "$sz" -le "$max_mmdb_bytes" ] || continue
								;;
							geoip-lite.metadb)
								[ "$has_geoip_metadb" -eq 0 ] || continue
								sz="$(prism_upgrade_file_size "$real_f")"
								[ "$sz" -gt 0 ] && [ "$sz" -le "$max_mmdb_bytes" ] || continue
								;;
							geosite.dat)
								[ "$uses_geosite" -eq 1 ] || continue
								sz="$(prism_upgrade_file_size "$real_f")"
								[ "$sz" -gt 0 ] && [ "$sz" -le "$max_geosite_bytes" ] || continue
								;;
							*)
								continue
								;;
						esac
						;;
				esac
				;;
		esac

		printf '%s\n' "$line" >> "$tmp"
	done

	mv -f "$tmp" "$conffiles"
}

append sysupgrade_init_conffiles prism_filter_conffiles
