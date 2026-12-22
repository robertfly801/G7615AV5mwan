#!/bin/sh
# Dual-stack (IPv4 + IPv6) service IP helpers shared by rule generation and updater.

FP_ENGINE_BIN="${FP_ENGINE_BIN:-/usr/sbin/flowproxy-engine}"

fp_service_file() {
	local vendor="$1"
	local fam="${2:-v4}"
	case "$vendor" in apple|microsoft) ;; *) return 1 ;; esac
	local suf=""
	[ "$fam" = "v6" ] && suf="6"
	local path="${FP_SERVICE_CACHE:-/etc/flowproxy/service-ips}/${vendor}${suf}.cidr"
	if [ ! -s "$path" ]; then
		path="/usr/share/flowproxy/service-ips/${vendor}${suf}.cidr"
	fi
	printf '%s\n' "$path"
}

fp_service_validate() {
	local file="$1"
	local fam="${2:-v4}"
	[ -s "$file" ] || return 1

	local stype="ipv4_addr"
	[ "$fam" = "v6" ] && stype="ipv6_addr"

	if [ -x "$FP_ENGINE_BIN" ]; then
		local out
		out=$("$FP_ENGINE_BIN" sanitize-set "$stype" --strict --public-only "$file" 2>/dev/null) || return 1
		[ -n "$out" ] || return 1
		printf '%s\n' "$out"
		return 0
	fi

	if [ "$fam" = "v6" ]; then
		LC_ALL=C awk '
			NF {
				if ($0 !~ /^[0-9a-fA-F:]+\/[0-9]+$/ || ++count > 8192) exit 1
				split($0, c, "/")
				plen = c[2] + 0
				if (plen < 16 || plen > 128) exit 1
				low = tolower(c[1])
				if (low ~ /^(::1?$|fe80:|fc|fd|ff|2001:db8:)/) exit 1
				print low "/" plen
			}
			END { if (!count) exit 1 }
		' "$file"
	else
		LC_ALL=C awk '
			NF {
				if ($0 !~ /^[0-9.]+\/[0-9]+$/ || ++count > 8192) exit 1
				if (split($0, c, "/") != 2 || c[2] < 8 || c[2] > 32 || split(c[1], a, ".") != 4) exit 1
				for (i = 1; i <= 4; i++)
					if (a[i] !~ /^[0-9]+$/ || a[i] > 255 || (length(a[i]) > 1 && substr(a[i], 1, 1) == "0")) exit 1
				if (a[1] == 0 || a[1] == 10 || a[1] == 127 || a[1] >= 224 ||
				    (a[1] == 169 && a[2] == 254) || (a[1] == 172 && a[2] >= 16 && a[2] <= 31) ||
				    (a[1] == 192 && a[2] == 168) || (a[1] == 100 && a[2] >= 64 && a[2] <= 127)) exit 1
				print $0
			}
			END { if (!count) exit 1 }
		' "$file"
	fi
}

fp_service_elements() {
	local vendor="$1"
	local fam="${2:-v4}"
	local path ranges
	path=$(fp_service_file "$vendor" "$fam") || return 1
	if [ ! -s "$path" ]; then
		# IPv6 vendor sets are optional until first online pull; IPv4 ships bundled CIDRs.
		[ "$fam" = "v6" ] && return 0
		return 1
	fi
	ranges=$(fp_service_validate "$path" "$fam") || return 1
	printf '%s\n' "$ranges" | awk 'NF { printf "%s%s", n++ ? ", " : "", $0 }'
}
