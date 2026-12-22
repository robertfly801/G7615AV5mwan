#!/bin/sh
# Shared validation and canonical policy loader; read-only and safe during preview.

fp_strip_v6_zone() {
	local v="${1:-}"
	v="${v#\[}"
	v="${v%\]}"
	v="${v%%%*}"
	printf '%s\n' "$v"
}

fp_policy_load() {
	local v
	v=$(uci -q get flowproxy.global.apple_ip_direct_enabled || true)
	FP_APPLE="${v:-0}"
	v=$(uci -q get flowproxy.global.microsoft_ip_direct_enabled || true)
	FP_MICROSOFT="${v:-0}"
	v=$(uci -q get flowproxy.global.domain_direct_enabled || true)
	FP_DOMAIN="${v:-0}"

	v=$(uci -q get flowproxy.global.ipv6_mode || true)
	case "$v" in
		bypass|aaaa_filter|divert) FP_IPV6_MODE="$v" ;;
		*) FP_IPV6_MODE="bypass" ;;
	esac

	v=$(uci -q get flowproxy.global.adblock_enabled || true)
	FP_ADBLOCK="${v:-0}"
	v=$(uci -q get flowproxy.global.adblock_response || true)
	case "$v" in
		zero_ip|nxdomain) FP_ADBLOCK_RESP="$v" ;;
		*) FP_ADBLOCK_RESP="nxdomain" ;;
	esac

	FP_SUFFIX=$({ uci -q get flowproxy.global.direct_domain_suffix || true; } | tr ' ' '\n' | awk '
		NF {
			s = tolower($0)
			sub(/^\*\./, "", s)
			sub(/^\+\./, "", s)
			sub(/\.$/, "", s)
			if (length(s) > 253 || s !~ /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/) exit 1
			print s
		}') || { echo 'Invalid domain suffix' >&2; return 1; }

	FP_KEYWORD=$({ uci -q get flowproxy.global.direct_domain_keyword || true; } | tr ' ' '\n' | awk '
		NF {
			s = tolower($0)
			if (length(s) > 253 || s !~ /^[a-z0-9_.-]+$/) exit 1
			print s
		}') || { echo 'Invalid domain keyword' >&2; return 1; }

	v=$(uci -q get flowproxy.global.direct_domain_dns || true)
	v=$(fp_strip_v6_zone "$v")
	FP_DIRECT_DNS="${v:-223.5.5.5}"

	FP_UPSTREAM=$(uci -q get flowproxy.global.proxy_server_ip_addr || true)
	if [ -z "$FP_UPSTREAM" ] && [ "$FP_IPV6_MODE" = "divert" ]; then
		FP_UPSTREAM=$(fp_strip_v6_zone "$(uci -q get flowproxy.global.proxy_server_ipv6_addr || true)")
	fi
	v=$(uci -q get flowproxy.global.proxy_server_dns_port || true)
	FP_UPSTREAM_PORT="${v:-53}"

	if [ "$(uci -q get flowproxy.global.dns_proxy_enabled || true)" != "1" ]; then
		# Prefer non-loopback IPv4 WAN DNS over IPv6 WAN DNS, avoiding self-loop addresses.
		FP_UPSTREAM=$(awk '
			$1 == "nameserver" {
				ip = $2
				sub(/%.*/, "", ip)
				if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && ip !~ /^127\./ && ip != "0.0.0.0") {
					v4 = ip
					exit
				}
				if (v6 == "" && index(ip, ":") > 0 && ip != "::1" && ip != "::" && tolower(ip) !~ /^fe80:/) {
					v6 = ip
				}
			}
			END {
				if (v4 != "") print v4
				else if (v6 != "") print v6
			}' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null || true)
		[ -n "$FP_UPSTREAM" ] || FP_UPSTREAM="$FP_DIRECT_DNS"
		FP_UPSTREAM_PORT=53
	fi
	[ -n "$FP_UPSTREAM" ] || FP_UPSTREAM="$FP_DIRECT_DNS"

	FP_DOMAIN_ACTIVE=0
	[ "$FP_DOMAIN" = "1" ] && [ -n "${FP_SUFFIX}${FP_KEYWORD}" ] && FP_DOMAIN_ACTIVE=1

	FP_AAAA_FILTER=0
	[ "$FP_IPV6_MODE" = "aaaa_filter" ] && FP_AAAA_FILTER=1

	FP_IPV6_DIVERT=0
	[ "$FP_IPV6_MODE" = "divert" ] && FP_IPV6_DIVERT=1

	FP_DNS_BRIDGE_ACTIVE=0
	if [ "$FP_DOMAIN_ACTIVE" = "1" ] || [ "$FP_ADBLOCK" = "1" ] || [ "$FP_AAAA_FILTER" = "1" ]; then
		FP_DNS_BRIDGE_ACTIVE=1
	fi

	local name
	for name in \
		fp_direct_domains fp_direct_domains_v6 \
		fp_apple_service_v4 fp_apple_service_v6 \
		fp_microsoft_service_v4 fp_microsoft_service_v6 \
		fp_proxy_dports
	do
		if uci -q get "flowproxy.$name" >/dev/null; then
			echo "Reserved internal set name: $name" >&2
			return 1
		fi
	done
	return 0
}

fp_dns_config() {
	printf 'listen 127.0.0.1 5533\nupstream %s %s\ndirect %s 53\n' \
		"$FP_UPSTREAM" "$FP_UPSTREAM_PORT" "$FP_DIRECT_DNS"
	printf 'domain_direct %s\naaaa_filter %s\nadblock %s\nadblock_response %s\nipv6_set %s\n' \
		"${FP_DOMAIN_ACTIVE:-0}" "${FP_AAAA_FILTER:-0}" "${FP_ADBLOCK:-0}" \
		"${FP_ADBLOCK_RESP:-nxdomain}" "${FP_IPV6_DIVERT:-0}"
	if [ "$FP_DOMAIN_ACTIVE" = "1" ]; then
		local value
		for value in $FP_SUFFIX; do printf 'suffix %s\n' "$value"; done
		for value in $FP_KEYWORD; do printf 'keyword %s\n' "$value"; done
	fi
}
