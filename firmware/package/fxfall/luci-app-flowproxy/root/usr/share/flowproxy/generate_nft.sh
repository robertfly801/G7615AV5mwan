#!/bin/sh
# FlowProxy v2.0 single-pass nftables configuration generator
# - Zero per-rule uci subprocess forks (uses /lib/functions.sh config_load)
# - Conntrack high-bit (0x30000) first-packet memoization fastpath
# - Dual-stack IPv4 + IPv6 diversion & NPU hardware offload isolation
# - FORWARD_GUARD (cures 60s fw4 asymmetric ct-invalid freeze) & safe DNS_HIJACK

. /lib/functions.sh

[ -n "$UCI_CONFIG_DIR" ] && export UCI_CONFIG_DIR

CONFIG="flowproxy"
NFT_TABLE="flowproxy"
OUTPUT_FILE="${FLOWPROXY_OUTPUT_FILE:-/tmp/flowproxy/nft.conf}"

if [ "${FLOWPROXY_PREVIEW:-0}" = "1" ]; then
	OUTPUT_FILE="/tmp/flowproxy/nft.preview.$$.conf"
fi

mkdir -p "$(dirname "$OUTPUT_FILE")"

. /usr/share/flowproxy/common.sh
. /usr/share/flowproxy/service_ips.sh
fp_policy_load || exit 1

DNS_CONFIG=""
if [ "$FP_DOMAIN_ACTIVE" = "1" ]; then
	DNS_CONFIG="${FLOWPROXY_WORK_DIR:-/tmp/flowproxy}/dns.generate.$$.conf"
	mkdir -p "$(dirname "$DNS_CONFIG")"
	fp_dns_config > "$DNS_CONFIG"
	if [ -x /usr/sbin/flowproxy-dns ]; then
		/usr/sbin/flowproxy-dns "$DNS_CONFIG" --check || { rm -f "$DNS_CONFIG"; exit 1; }
	fi
fi
trap '[ -z "$DNS_CONFIG" ] || rm -f "$DNS_CONFIG"; [ "${FLOWPROXY_PREVIEW:-0}" != "1" ] || rm -f "$OUTPUT_FILE"' EXIT

if [ "${1:-}" = "runtime" ]; then
	ROUTING_TABLE=$(uci -q get "$CONFIG.global.routing_table" || true)
	ROUTING_TABLE="${ROUTING_TABLE:-888}"
	echo "--- [ nftables live rules ] ---"
	if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
		nft list table inet "$NFT_TABLE" 2>/dev/null | awk '
			BEGIN { count = 0; skip = 0 }
			/elements = \{/ {
				if ($0 ~ /\}/) { print $0; next }
				print $0; skip = 1; count = 0; next
			}
			skip == 1 && /\}/ {
				if (count >= 20) printf "\t\t\t     ... (items truncated for preview)\n"
				print $0; skip = 0; next
			}
			skip == 1 {
				count++
				if (count < 20) print $0
				next
			}
			{ print $0 }'
	else
		echo "(table not found)"
	fi
	echo ""
	echo "--- [ IPv4 policy rules & table $ROUTING_TABLE ] ---"
	ip -4 rule show 2>/dev/null || true
	ip -4 route show table "$ROUTING_TABLE" 2>/dev/null || echo "(IPv4 table empty)"
	echo ""
	echo "--- [ IPv6 policy rules & table $ROUTING_TABLE ] ---"
	ip -6 rule show 2>/dev/null || true
	ip -6 route show table "$ROUTING_TABLE" 2>/dev/null || echo "(IPv6 table empty)"
	if [ -x "$FP_ENGINE_BIN" ]; then
		echo ""
		echo "--- [ ZTE NPU Hardware Offload & FlowProxy SHM Telemetry ] ---"
		"$FP_ENGINE_BIN" npu-status 2>/dev/null || true
	fi
	exit 0
fi

ENABLED_SETS=" "
NONEMPTY_SETS=" "
HAS_CUSTOM_RULE_COUNTER=0
GEN_FAILED=0

log_debug() {
	[ "${FLOWPROXY_LOG_LEVEL:-}" = "debug" ] && echo "DEBUG: $*" >&2 || true
}

download_missing_list() {
	local raw_url="$1" target="$2" set_type="$3"
	local url
	url=$(apply_github_proxy "$raw_url")
	local tmp_dl="${target}.init.$$"
	mkdir -p "$(dirname "$target")"
	# S-13: https only, certificate verification never skipped; without a
	# verifying downloader this fails closed instead of accepting plaintext.
	case "$url" in
		https://*) ;;
		*) return 1 ;;
	esac
	if command -v curl >/dev/null 2>&1; then
		curl --noproxy '*' --proto '=https' --proto-redir '=https' \
			--location --max-redirs 3 --fail --silent --show-error \
			--connect-timeout 8 --max-time 25 --max-filesize 8388608 \
			"$url" -o "$tmp_dl" || { rm -f "$tmp_dl"; return 1; }
	elif command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -T 15 -O "$tmp_dl" "$url" || { rm -f "$tmp_dl"; return 1; }
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$tmp_dl" "$url" --timeout=15 || { rm -f "$tmp_dl"; return 1; }
	else
		return 1
	fi

	local valid_cnt
	valid_cnt=$(fp_sanitize_elements "$set_type" "$tmp_dl" | wc -l | tr -d ' ')
	if [ "${valid_cnt:-0}" -lt 1 ]; then
		rm -f "$tmp_dl"
		return 1
	fi
	chmod 0644 "$tmp_dl" 2>/dev/null || true
	mv -f "$tmp_dl" "$target"
}

get_file_elements() {
	local file_path="$1"
	local set_type="$2"
	[ -f "$file_path" ] || return 0

	if [ "${FLOWPROXY_PREVIEW:-0}" = "1" ]; then
		fp_sanitize_elements "$set_type" "$file_path" | awk '
			BEGIN { count = 0; total = 0 }
			NF {
				total++
				if (count < 80) {
					if (count > 0) {
						printf ", "
						if (count % 4 == 0) printf "\n\t\t\t     "
					}
					printf "%s", $0
					count++
				}
			}
			END {
				if (total > 80) printf ", ... (%d more items omitted for preview)", total - 80
			}'
		return 0
	fi

	fp_sanitize_elements "$set_type" "$file_path" | awk '
		BEGIN { count = 0 }
		NF {
			if (count > 0) {
				printf ", "
				if (count % 6 == 0) printf "\n\t\t\t     "
			}
			printf "%s", $0
			count++
		}
		END { if (count > 0) print "" }'
}

local_lan_gua_v6_prefixes() {
	ip -o -6 addr show scope global 2>/dev/null | awk '
		$2 != "lo" && $2 !~ /^(pppoe|wan|eth1|pon)/ {
			for (i = 3; i <= NF; i++) {
				if ($i == "inet6" && (i + 1) <= NF) print $(i + 1)
			}
		}' | fp_sanitize_elements ipv6_addr 2>/dev/null | awk 'NF { printf ", %s", $0 }'
}

append_csv_elem() {
	local val="$1"
	[ -n "$val" ] || return 0
	if [ -n "$_CUR_SET_ELEMS" ]; then
		_CUR_SET_ELEMS="${_CUR_SET_ELEMS}, ${val}"
	else
		_CUR_SET_ELEMS="${val}"
	fi
}

emit_nftset_cb() {
	local section="$1"
	[ "$GEN_FAILED" = "0" ] || return 0

	local enabled stype auto_gen file_path download_url is_interval auto_merge
	config_get enabled "$section" enabled "1"
	[ "$enabled" = "0" ] && { log_debug "Set $section disabled, skipping"; return 0; }

	config_get stype "$section" type "ipv4_addr"
	if [ "$stype" = "ipv6_addr" ] && [ "$FP_IPV6_DIVERT" != "1" ]; then
		# Skip loading large IPv6 sets into kernel memory unless IPv6 diversion is active
		return 0
	fi

	ENABLED_SETS="${ENABLED_SETS}@${section} "
	_CUR_SET_ELEMS=""

	if [ "$section" = "private_dst_ip_v4" ]; then
		config_get auto_gen "$section" auto_generate "1"
		if [ "$auto_gen" = "1" ]; then
			_CUR_SET_ELEMS="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
		fi
	elif [ "$section" = "private_dst_ip_v6" ]; then
		config_get auto_gen "$section" auto_generate "1"
		if [ "$auto_gen" = "1" ]; then
			local dyn_v6
			dyn_v6=$(local_lan_gua_v6_prefixes || true)
			_CUR_SET_ELEMS="::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8${dyn_v6}"
		fi
	fi

	config_list_foreach "$section" elements append_csv_elem

	config_get file_path "$section" file_path ""
	config_get download_url "$section" download_url ""
	if [ -n "$download_url" ] && [ -n "$file_path" ] && [ ! -f "$file_path" ]; then
		if [ "${FLOWPROXY_VALIDATE:-0}" = "1" ]; then
			if [ "$section" != "chnroute_dst_ip_v6" ]; then
				echo "Missing list file during import validation: $file_path" >&2
				GEN_FAILED=1
				return 1
			fi
		elif [ "${FLOWPROXY_PREVIEW:-0}" != "1" ] && [ "$section" != "chnroute_dst_ip_v6" ]; then
			download_missing_list "$download_url" "$file_path" "$stype" || \
				echo "Warning: initial download failed for $section; continuing with empty file set" >&2
		fi
	fi

	if [ -n "$file_path" ] && [ -f "$file_path" ]; then
		local file_elems
		file_elems=$(get_file_elements "$file_path" "$stype")
		if [ -n "$file_elems" ]; then
			append_csv_elem "$file_elems"
		fi
	fi

	[ -n "$_CUR_SET_ELEMS" ] && NONEMPTY_SETS="${NONEMPTY_SETS}@${section} "

	is_interval=0
	auto_merge=0
	case "$stype" in
		ipv4_addr|ipv6_addr|inet_service)
			is_interval=1
			auto_merge=1
			;;
		ether_addr)
			case "$_CUR_SET_ELEMS" in *-* ) is_interval=1 ;; esac
			;;
	esac

	{
		printf '\tset %s {\n' "$section"
		printf '\t\ttype %s\n' "$stype"
		[ "$is_interval" = "1" ] && printf '\t\tflags interval\n'
		[ "$auto_merge" = "1" ] && printf '\t\tauto-merge\n'
		[ -n "$_CUR_SET_ELEMS" ] && printf '\t\telements = { %s }\n' "$_CUR_SET_ELEMS"
		printf '\t}\n\n'
	} >> "$OUTPUT_FILE"
}

check_rule_counter_cb() {
	local section="$1"
	local en cnt
	config_get en "$section" enabled "1"
	[ "$en" = "0" ] && return 0
	config_get cnt "$section" counter "0"
	[ "$cnt" = "1" ] && HAS_CUSTOM_RULE_COUNTER=1
}

validate_raw_expr() {
	local expr="$1"
	case "$expr" in
		*";"*|*"#"*|*"}"*|*"{"*)
			local ok
			ok=$(printf '%s' "$expr" | awk '
				/[;#[:cntrl:]]/ { exit 1 }
				{
					d = 0
					for (i = 1; i <= length($0); i++) {
						c = substr($0, i, 1)
						if (c == "{") d++
						else if (c == "}") d--
						if (d < 0) exit 1
					}
					if (d != 0) exit 1
				}' && echo 1 || echo 0)
			[ "$ok" = "1" ] || return 1
			;;
	esac
	return 0
}

emit_rule_cb() {
	local section="$1"
	local proto="$2"
	local enabled match_type match_value action counter

	config_get enabled "$section" enabled "1"
	[ "$enabled" = "0" ] && return 0
	config_get match_type "$section" match_type "dst_ip"
	config_get match_value "$section" match_value ""
	[ -n "$match_value" ] || return 0
	config_get action "$section" action "return"
	config_get counter "$section" counter "0"

	case "$action" in return|accept|drop|proxy) ;; *) action="return" ;; esac

	if [ "$match_type" = "dst_ip6" ] || [ "$match_type" = "src_ip6" ]; then
		[ "$FP_IPV6_DIVERT" = "1" ] || return 0
	fi

	case "$match_value" in
		@*)
			local set_ref="${match_value%% *}"
			case "$ENABLED_SETS" in
				*" ${set_ref} "*) ;;
				*) return 0 ;;
			esac
			;;
	esac

	match_value=$(printf '%s' "$match_value" | sed -E 's/ (return|accept|drop|proxy)$//g')
	validate_raw_expr "$match_value" || {
		echo "Unsafe custom rule expression in $section" >&2
		GEN_FAILED=1
		return 1
	}

	local segment=""
	case "$match_type" in
		src_mac)  segment="ether saddr $match_value meta l4proto $proto" ;;
		src_ip)   segment="ip saddr $match_value ip protocol $proto" ;;
		dst_ip)   segment="ip daddr $match_value ip protocol $proto" ;;
		src_ip6)  segment="ip6 saddr $match_value meta l4proto $proto" ;;
		dst_ip6)  segment="ip6 daddr $match_value meta l4proto $proto" ;;
		src_port) segment="meta l4proto $proto $proto sport $match_value" ;;
		dst_port) segment="meta l4proto $proto $proto dport $match_value" ;;
		*)        segment="$match_value meta l4proto $proto" ;;
	esac

	local line="        $segment"
	[ "$counter" = "1" ] && line="$line counter"
	if [ "$action" = "return" ]; then
		line="$line $DIRECT_VERDICT"
	elif [ "$action" = "accept" ] && [ "$USE_CT_FASTPATH" = "1" ]; then
		line="$line goto FP_MARK_DIRECT"
	elif [ "$action" = "proxy" ]; then
		line="$line $PROXY_VERDICT"
	else
		line="$line $action"
	fi
	printf '%s\n' "$line" >> "$OUTPUT_FILE"
}

config_load "$CONFIG"

config_get TCP_ENABLED global tcp_enabled "1"
config_get UDP_ENABLED global udp_enabled "1"
config_get RAW_MARK global traffic_mark "0x666"
TRAFFIC_MARK=$(normalize_mark "$RAW_MARK")
config_get PROXY_SERVER_IP_ADDR global proxy_server_ip_addr ""
config_get RAW_PROXY_IP6 global proxy_server_ipv6_addr ""
PROXY_SERVER_IPV6_ADDR=$(fp_strip_v6_zone "$RAW_PROXY_IP6")
config_get LAN_FILTER_MODE global lan_filter_mode "all"
config_get DPORT_MODE global dport_mode "all"
config_get CT_FASTPATH_CFG global ct_fastpath "auto"
config_get TCP_MSS_CLAMP global tcp_mss_clamp "1"
config_get QUIC_DROP global quic_drop_enabled "0"
config_get DNS_HIJACK global dns_hijack_enabled "0"
config_get CONF_IFACE global interface "auto"

PROBE_IFACE=$(resolve_proxy_iface "$CONF_IFACE" "$PROXY_SERVER_IP_ADDR")
SIDECAR_MAC=""
if [ "${FLOWPROXY_VALIDATE:-0}" != "1" ]; then
	[ -n "$PROXY_SERVER_IP_ADDR" ] && SIDECAR_MAC=$(resolve_neighbor_mac "$PROXY_SERVER_IP_ADDR" "$PROBE_IFACE" || true)
	if [ -z "$SIDECAR_MAC" ] && [ -n "$PROXY_SERVER_IPV6_ADDR" ]; then
		SIDECAR_MAC=$(resolve_neighbor_mac "$PROXY_SERVER_IPV6_ADDR" "$PROBE_IFACE" || true)
	fi
fi

[ "$TCP_ENABLED" = "1" ] && config_foreach check_rule_counter_cb tcp_rule
[ "$UDP_ENABLED" = "1" ] && config_foreach check_rule_counter_cb udp_rule

USE_CT_FASTPATH=0
if [ "$CT_FASTPATH_CFG" = "1" ]; then
	USE_CT_FASTPATH=1
elif [ "$CT_FASTPATH_CFG" = "auto" ] && [ "$HAS_CUSTOM_RULE_COUNTER" = "0" ]; then
	USE_CT_FASTPATH=1
fi

PROXY_DPORTS_CSV=""
_append_dport_cb() {
	local clean
	clean=$(printf '%s\n' "$1" | fp_sanitize_elements inet_service 2>/dev/null | tr '\n' ',' | sed 's/,$//; s/,/, /g')
	[ -n "$clean" ] && PROXY_DPORTS_CSV="${PROXY_DPORTS_CSV:+$PROXY_DPORTS_CSV, }$clean"
}
if [ "$DPORT_MODE" = "common" ]; then
	PROXY_DPORTS_CSV="80, 443, 8080, 8443"
elif [ "$DPORT_MODE" = "custom" ]; then
	config_list_foreach global proxy_dports _append_dport_cb
fi

cat > "$OUTPUT_FILE" << EOF
#!/usr/sbin/nft -f
table inet $NFT_TABLE
flush table inet $NFT_TABLE

table inet $NFT_TABLE {
EOF

config_foreach emit_nftset_cb nftset
[ "$GEN_FAILED" = "0" ] || exit 1

if [ -n "$PROXY_DPORTS_CSV" ]; then
	cat >> "$OUTPUT_FILE" << EOF
	set fp_proxy_dports {
		type inet_service
		flags interval
		auto-merge
		elements = { $PROXY_DPORTS_CSV }
	}

EOF
fi

for vendor in apple microsoft; do
	flag="$FP_APPLE"
	[ "$vendor" != "microsoft" ] || flag="$FP_MICROSOFT"
	elements=""
	[ "$flag" != "1" ] || elements=$(fp_service_elements "$vendor" v4) || exit 1
	{
		printf '\tset fp_%s_service_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n' "$vendor"
		[ -z "$elements" ] || printf '\t\telements = { %s }\n' "$elements"
		printf '\t}\n\n'
	} >> "$OUTPUT_FILE"

	if [ "$FP_IPV6_DIVERT" = "1" ]; then
		elements6=""
		[ "$flag" != "1" ] || elements6=$(fp_service_elements "$vendor" v6) || true
		{
			printf '\tset fp_%s_service_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n' "$vendor"
			[ -z "$elements6" ] || printf '\t\telements = { %s }\n' "$elements6"
			printf '\t}\n\n'
		} >> "$OUTPUT_FILE"
	fi
done

{
	printf '\tset fp_direct_domains {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\ttimeout 1d\n'
	if [ "$FP_DOMAIN_ACTIVE" = "1" ] && [ -n "$DNS_CONFIG" ] && [ -x /usr/sbin/flowproxy-dns ]; then
		/usr/sbin/flowproxy-dns "$DNS_CONFIG" --restore || exit 1
	fi
	printf '\t}\n\n'
} >> "$OUTPUT_FILE"

if [ "$FP_IPV6_DIVERT" = "1" ]; then
	{
		printf '\tset fp_direct_domains_v6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t\ttimeout 1d\n'
		if [ "$FP_DOMAIN_ACTIVE" = "1" ] && [ -n "$DNS_CONFIG" ] && [ -x /usr/sbin/flowproxy-dns ]; then
			/usr/sbin/flowproxy-dns "$DNS_CONFIG" --restore-v6 || exit 1
		fi
		printf '\t}\n\n'
	} >> "$OUTPUT_FILE"
fi

DIRECT_VERDICT="return"
PROXY_VERDICT="meta mark set $TRAFFIC_MARK accept"
if [ "$USE_CT_FASTPATH" = "1" ]; then
	DIRECT_VERDICT="goto FP_MARK_DIRECT"
	PROXY_VERDICT="goto FP_MARK_PROXY"
	# Isolate ct mark writes in dedicated helper chains so asymmetric sidecar packets
	# in ct state invalid (ct == NULL) never NFT_BREAK before meta mark / accept executes.
	cat >> "$OUTPUT_FILE" << EOF
    chain FP_MARK_DIRECT {
        ct state { new, established, related } ct mark set ct mark & 0xfffcffff | 0x00010000
        accept
    }

    chain FP_MARK_PROXY {
        ct state { new, established, related } ct mark set ct mark & 0xfffcffff | 0x00020000
        meta mark set $TRAFFIC_MARK accept
    }

EOF
fi

# Protocol sub-chains (retained exact names LAN_MARKFLOW_TCP / LAN_MARKFLOW_UDP)
if [ "$TCP_ENABLED" = "1" ]; then
	echo "    chain LAN_MARKFLOW_TCP {" >> "$OUTPUT_FILE"
	config_foreach emit_rule_cb tcp_rule "tcp"
	[ "$GEN_FAILED" = "0" ] || exit 1
	echo "        meta l4proto tcp counter $PROXY_VERDICT" >> "$OUTPUT_FILE"
	echo "    }" >> "$OUTPUT_FILE"
fi

if [ "$UDP_ENABLED" = "1" ]; then
	echo "    chain LAN_MARKFLOW_UDP {" >> "$OUTPUT_FILE"
	config_foreach emit_rule_cb udp_rule "udp"
	[ "$GEN_FAILED" = "0" ] || exit 1
	if [ "$QUIC_DROP" = "1" ]; then
		echo "        meta l4proto udp udp dport 443 counter drop" >> "$OUTPUT_FILE"
	fi
	echo "        meta l4proto udp counter $PROXY_VERDICT" >> "$OUTPUT_FILE"
	echo "    }" >> "$OUTPUT_FILE"
fi

# Unified PREROUTING_DIVERT entry chain (deduplicates shared exemptions across TCP & UDP)
cat >> "$OUTPUT_FILE" << EOF

    chain PREROUTING_DIVERT {
        type filter hook prerouting priority mangle; policy accept;
EOF
[ -n "$PROBE_IFACE" ] && echo "        iifname != \"$PROBE_IFACE\" return" >> "$OUTPUT_FILE"
echo "        fib daddr type { unspec, local, anycast, multicast } return" >> "$OUTPUT_FILE"
echo "        ct status dnat $DIRECT_VERDICT" >> "$OUTPUT_FILE"
[ -n "$SIDECAR_MAC" ] && echo "        ether saddr $SIDECAR_MAC return" >> "$OUTPUT_FILE"

if [ "$FP_IPV6_DIVERT" != "1" ]; then
	echo "        meta nfproto ipv6 return" >> "$OUTPUT_FILE"
else
	echo "        meta nfproto ipv6 meta l4proto udp udp dport { 546, 547 } return" >> "$OUTPUT_FILE"
fi

[ -n "$PROXY_SERVER_IP_ADDR" ] && echo "        ip saddr $PROXY_SERVER_IP_ADDR return" >> "$OUTPUT_FILE"
if [ "$FP_IPV6_DIVERT" = "1" ] && [ -n "$PROXY_SERVER_IPV6_ADDR" ]; then
	echo "        ip6 saddr $PROXY_SERVER_IPV6_ADDR return" >> "$OUTPUT_FILE"
fi

if [ "$USE_CT_FASTPATH" = "1" ]; then
	echo "        ct mark & 0x00030000 == 0x00010000 counter return" >> "$OUTPUT_FILE"
	echo "        ct mark & 0x00030000 == 0x00020000 counter meta mark set $TRAFFIC_MARK accept" >> "$OUTPUT_FILE"
fi

# LAN device access control mode (all / blacklist / whitelist) — uses goto & NONEMPTY_SETS
if [ "$LAN_FILTER_MODE" = "whitelist" ]; then
	HAS_WL_ELEM=0
	case "$NONEMPTY_SETS" in *" @proxy_src_mac "*|*" @proxy_src_ip_v4 "*|*" @proxy_src_ip_v6 "*) HAS_WL_ELEM=1 ;; esac
	if [ "$HAS_WL_ELEM" = "1" ]; then
		case "$NONEMPTY_SETS" in *" @proxy_src_mac "*) echo "        ether saddr @proxy_src_mac goto PREROUTING_PROTO" >> "$OUTPUT_FILE" ;; esac
		case "$NONEMPTY_SETS" in *" @proxy_src_ip_v4 "*) echo "        ip saddr @proxy_src_ip_v4 goto PREROUTING_PROTO" >> "$OUTPUT_FILE" ;; esac
		if [ "$FP_IPV6_DIVERT" = "1" ]; then
			case "$NONEMPTY_SETS" in *" @proxy_src_ip_v6 "*) echo "        ip6 saddr @proxy_src_ip_v6 goto PREROUTING_PROTO" >> "$OUTPUT_FILE" ;; esac
		fi
	fi
	# Non-whitelisted devices (or empty whitelist) terminate cleanly with direct verdict
	echo "        $DIRECT_VERDICT" >> "$OUTPUT_FILE"
else
	if [ "$LAN_FILTER_MODE" = "blacklist" ]; then
		case "$NONEMPTY_SETS" in *" @no_proxy_src_mac "*) echo "        ether saddr @no_proxy_src_mac $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
		case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v4 "*) echo "        ip saddr @no_proxy_src_ip_v4 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
		if [ "$FP_IPV6_DIVERT" = "1" ]; then
			case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v6 "*) echo "        ip6 saddr @no_proxy_src_ip_v6 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
		fi
	elif [ "$HAS_CUSTOM_RULE_COUNTER" = "0" ]; then
		case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v4 "*) echo "        ip saddr @no_proxy_src_ip_v4 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
		if [ "$FP_IPV6_DIVERT" = "1" ]; then
			case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v6 "*) echo "        ip6 saddr @no_proxy_src_ip_v6 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
		fi
	fi
	echo "        goto PREROUTING_PROTO" >> "$OUTPUT_FILE"
fi

cat >> "$OUTPUT_FILE" << EOF
    }

    chain PREROUTING_PROTO {
EOF

if [ -n "$PROXY_DPORTS_CSV" ]; then
	echo "        meta l4proto tcp tcp dport != @fp_proxy_dports $DIRECT_VERDICT" >> "$OUTPUT_FILE"
	echo "        meta l4proto udp udp dport != @fp_proxy_dports $DIRECT_VERDICT" >> "$OUTPUT_FILE"
fi

if [ "$HAS_CUSTOM_RULE_COUNTER" = "0" ]; then
	case "$NONEMPTY_SETS" in *" @no_proxy_dst_ip_v4 "*) echo "        ip daddr @no_proxy_dst_ip_v4 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
fi

[ "$FP_APPLE" = "1" ] && echo "        ip daddr @fp_apple_service_v4 counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"
[ "$FP_MICROSOFT" = "1" ] && echo "        ip daddr @fp_microsoft_service_v4 counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"
[ "$FP_DOMAIN_ACTIVE" = "1" ] && echo "        ip daddr @fp_direct_domains counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"

if [ "$FP_IPV6_DIVERT" = "1" ]; then
	case "$NONEMPTY_SETS" in *" @private_dst_ip_v6 "*) echo "        ip6 daddr @private_dst_ip_v6 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
	[ "$FP_APPLE" = "1" ] && echo "        ip6 daddr @fp_apple_service_v6 counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"
	[ "$FP_MICROSOFT" = "1" ] && echo "        ip6 daddr @fp_microsoft_service_v6 counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"
	[ "$FP_DOMAIN_ACTIVE" = "1" ] && echo "        ip6 daddr @fp_direct_domains_v6 counter $DIRECT_VERDICT" >> "$OUTPUT_FILE"
	case "$NONEMPTY_SETS" in *" @chnroute_dst_ip_v6 "*) echo "        ip6 daddr @chnroute_dst_ip_v6 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
	case "$NONEMPTY_SETS" in *" @no_proxy_dst_ip_v6 "*) echo "        ip6 daddr @no_proxy_dst_ip_v6 $DIRECT_VERDICT" >> "$OUTPUT_FILE" ;; esac
fi

[ "$TCP_ENABLED" = "1" ] && echo "        meta l4proto tcp jump LAN_MARKFLOW_TCP" >> "$OUTPUT_FILE"
[ "$UDP_ENABLED" = "1" ] && echo "        meta l4proto udp jump LAN_MARKFLOW_UDP" >> "$OUTPUT_FILE"
echo "    }" >> "$OUTPUT_FILE"

# FORWARD_GUARD: runs at priority filter - 5 (before fw4 filter 0) so diverted
# asymmetric hairpin flows never hit fw4 `ct state invalid drop` or pollute NPU ZCAM,
# while direct flows (mark != TRAFFIC_MARK) continue into fw4 `flow add @ft` -> ZTE NPU!
cat >> "$OUTPUT_FILE" << EOF

    chain FORWARD_GUARD {
        type filter hook forward priority filter - 5; policy accept;
EOF
if [ "$TCP_MSS_CLAMP" = "1" ]; then
	echo "        meta mark $TRAFFIC_MARK tcp flags syn / syn,rst tcp option maxseg size set rt mtu" >> "$OUTPUT_FILE"
fi
cat >> "$OUTPUT_FILE" << EOF
        meta mark $TRAFFIC_MARK counter accept
    }
EOF

# Optional LAN Port-53 DNS Transparent Hijack (strictly exempts Sidecar L2 MAC + IPv4/IPv6 to prevent dual-stack loops)
if [ "$DNS_HIJACK" = "1" ]; then
	DNSMASQ_PORT=$(uci -q get dhcp.@dnsmasq[0].port || true)
	DNSMASQ_PORT="${DNSMASQ_PORT:-53}"
	case "$DNSMASQ_PORT" in ''|*[!0-9]*) DNSMASQ_PORT=53 ;; esac
	if [ "$DNSMASQ_PORT" -ge 1 ] && [ "$DNSMASQ_PORT" -le 65535 ]; then
		if [ "$LAN_FILTER_MODE" = "whitelist" ] && [ "$FP_ADBLOCK" != "1" ]; then
			cat >> "$OUTPUT_FILE" << EOF

    chain DNS_HIJACK_REDIRECT {
        meta l4proto udp udp dport 53 counter redirect to :$DNSMASQ_PORT
        meta l4proto tcp tcp dport 53 counter redirect to :$DNSMASQ_PORT
    }
EOF
		fi
		cat >> "$OUTPUT_FILE" << EOF

    chain DNS_HIJACK {
        type nat hook prerouting priority dstnat - 5; policy accept;
EOF
		[ -n "$PROBE_IFACE" ] && echo "        iifname != \"$PROBE_IFACE\" return" >> "$OUTPUT_FILE"
		[ -n "$SIDECAR_MAC" ] && echo "        ether saddr $SIDECAR_MAC return" >> "$OUTPUT_FILE"
		[ -n "$PROXY_SERVER_IP_ADDR" ] && echo "        ip saddr $PROXY_SERVER_IP_ADDR return" >> "$OUTPUT_FILE"
		[ -n "$PROXY_SERVER_IPV6_ADDR" ] && echo "        ip6 saddr $PROXY_SERVER_IPV6_ADDR return" >> "$OUTPUT_FILE"
		echo "        fib daddr type local return" >> "$OUTPUT_FILE"
		if [ "$LAN_FILTER_MODE" = "whitelist" ] && [ "$FP_ADBLOCK" != "1" ]; then
			case "$NONEMPTY_SETS" in *" @proxy_src_mac "*) echo "        ether saddr @proxy_src_mac goto DNS_HIJACK_REDIRECT" >> "$OUTPUT_FILE" ;; esac
			case "$NONEMPTY_SETS" in *" @proxy_src_ip_v4 "*) echo "        ip saddr @proxy_src_ip_v4 goto DNS_HIJACK_REDIRECT" >> "$OUTPUT_FILE" ;; esac
			if [ "$FP_IPV6_DIVERT" = "1" ]; then
				case "$NONEMPTY_SETS" in *" @proxy_src_ip_v6 "*) echo "        ip6 saddr @proxy_src_ip_v6 goto DNS_HIJACK_REDIRECT" >> "$OUTPUT_FILE" ;; esac
			fi
			echo "        return" >> "$OUTPUT_FILE"
			echo "    }" >> "$OUTPUT_FILE"
		else
			case "$NONEMPTY_SETS" in *" @no_proxy_src_mac "*) echo "        ether saddr @no_proxy_src_mac return" >> "$OUTPUT_FILE" ;; esac
			case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v4 "*) echo "        ip saddr @no_proxy_src_ip_v4 return" >> "$OUTPUT_FILE" ;; esac
			case "$NONEMPTY_SETS" in *" @no_proxy_src_ip_v6 "*) echo "        ip6 saddr @no_proxy_src_ip_v6 return" >> "$OUTPUT_FILE" ;; esac
			cat >> "$OUTPUT_FILE" << EOF
        meta l4proto udp udp dport 53 counter redirect to :$DNSMASQ_PORT
        meta l4proto tcp tcp dport 53 counter redirect to :$DNSMASQ_PORT
    }
EOF
		fi
	fi
fi

echo "}" >> "$OUTPUT_FILE"
cat "$OUTPUT_FILE"
