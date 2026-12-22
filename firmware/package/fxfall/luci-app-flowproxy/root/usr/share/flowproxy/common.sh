#!/bin/sh
# FlowProxy v2.0 unified runtime library:
# - ZTE NPU (fnoffload / 16 MiB SE-HASH) coordination
# - ICMP Redirect & strict RPF trap suppression with exact sysctl backup/restore
# - Dual-stack (IPv4 + IPv6) policy routing & L2/L3 watchdog probing
# - Deduplicated fallback plane & self-healing DNS backup/restore

UCI_CONFIG="flowproxy"
LOG_FILE="/var/log/flowproxy.log"
NFT_CONF="/tmp/flowproxy/nft.conf"
GENERATE_SCRIPT="/usr/share/flowproxy/generate_nft.sh"
FP_ENGINE_BIN="${FP_ENGINE_BIN:-/usr/sbin/flowproxy-engine}"
STATE_FILE="/var/run/flowproxy.running"
DEGRADED_FILE="/var/run/flowproxy.degraded"
PAUSE_REASON_FILE="/tmp/flowproxy/guard-paused"
HEALTH_JSON_FILE="/tmp/flowproxy/health.json"
ADBLOCK_SIG_FILE="/tmp/flowproxy/adblock.sig"
GEN_FILE="/var/run/flowproxy.gen"
MARK_FILE="/var/run/flowproxy.mark"
SYSCTL_STATE_FILE="/var/run/flowproxy.sysctl.state"
TARGET_FILE="/var/run/flowproxy.target"
WD_CFG_FILE="/var/run/flowproxy.wd_cfg"
WD_PID_FILE="/var/run/flowproxy.wd_pid"
LOCK_FILE="/var/lock/flowproxy.lock"
DNS_BACKUP_FILE="/etc/flowproxy/dns_backup.state"

. /usr/share/flowproxy/policy.sh

get_level_weight() {
	case "$1" in
		debug) echo 0 ;;
		info)  echo 1 ;;
		warn)  echo 2 ;;
		error) echo 3 ;;
		*)     echo 1 ;;
	esac
}

log_msg() {
	local level="$1"; shift
	local msg="$*"
	local timestamp
	timestamp=$(date '+%Y-%m-%d %H:%M:%S')

	local conf_level
	conf_level=$(uci -q get "$UCI_CONFIG.global.log_level" || true)
	conf_level="${conf_level:-info}"
	local conf_weight msg_weight
	conf_weight=$(get_level_weight "$conf_level")
	msg_weight=$(get_level_weight "$level")
	[ "$msg_weight" -lt "$conf_weight" ] && return 0

	local max_size max_count current_size
	max_size=$(uci -q get "$UCI_CONFIG.global.log_size" || true)
	case "$max_size" in ''|*[!0-9]*) max_size=1024 ;; esac
	[ "$max_size" -lt 64 ] && max_size=64

	max_count=$(uci -q get "$UCI_CONFIG.global.log_count" || true)
	case "$max_count" in ''|*[!0-9]*) max_count=3 ;; esac
	[ "$max_count" -lt 1 ] && max_count=1
	[ "$max_count" -gt 10 ] && max_count=10

	mkdir -p "$(dirname "$LOG_FILE")"
	current_size=$(du -k "$LOG_FILE" 2>/dev/null | cut -f1 || true)
	if [ "${current_size:-0}" -gt "$max_size" ]; then
		rm -f "$LOG_FILE.old"
		local idx=$((max_count - 1))
		while [ "$idx" -ge 1 ]; do
			[ -f "${LOG_FILE}.${idx}" ] && mv -f "${LOG_FILE}.${idx}" "${LOG_FILE}.$((idx + 1))"
			idx=$((idx - 1))
		done
		mv -f "$LOG_FILE" "${LOG_FILE}.1"
		: > "$LOG_FILE"
	fi

	printf '[%s] [%s] %s\n' "$timestamp" "$level" "$msg" >> "$LOG_FILE"
}

_exec_clean_fd() {
	(
		exec 8>&- 9>&- 1000>&- 2>/dev/null || true
		"$@"
	)
}

normalize_mark() {
	local raw="${1:-0x666}"
	case "$raw" in
		0x*[!0-9a-fA-F]*|0X*[!0-9a-fA-F]*)
			echo "0x666"
			;;
		0x*|0X*)
			printf '0x%x\n' "$((raw))" 2>/dev/null || echo "0x666"
			;;
		''|*[!0-9]*)
			echo "0x666"
			;;
		*)
			printf '0x%x\n' "$raw" 2>/dev/null || echo "0x666"
			;;
	esac
}

is_reserved_routing_table() {
	local t="${1:-}"
	case "$t" in
		''|*[!0-9]*|0|253|254|255) return 0 ;;
		*) return 1 ;;
	esac
}

apply_github_proxy() {
	local url="${1:-}"
	local proxy="${2:-}"
	[ -z "$proxy" ] && proxy=$(uci -q get "$UCI_CONFIG.global.github_proxy" || true)
	proxy=$(printf '%s' "$proxy" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s#/*$##')
	[ -n "$proxy" ] || { printf '%s\n' "$url"; return 0; }

	# S-13: an http:// proxy prefix would downgrade the fetch to plaintext;
	# ignore it (direct https) rather than silently weakening verification.
	case "$proxy" in
		https://*) ;;
		*) printf '%s\n' "$url"; return 0 ;;
	esac

	# Never double-prefix an already proxied URL
	case "$url" in
		"${proxy}/"*) printf '%s\n' "$url"; return 0 ;;
	esac

	# Strictly scope rewriting to GitHub raw/web domains (never api.github.com or Office365)
	case "$url" in
		https://github.com/*|https://raw.githubusercontent.com/*|https://gist.githubusercontent.com/*)
			printf '%s/%s\n' "$proxy" "$url"
			;;
		*)
			printf '%s\n' "$url"
			;;
	esac
}

fp_sanitize_elements() {
	local stype="$1"
	shift
	if [ -x "$FP_ENGINE_BIN" ]; then
		"$FP_ENGINE_BIN" sanitize-set "$stype" "$@"
		return $?
	fi

	# Architecture-independent POSIX awk fallback for offline cross-arch validation
	local strict=0
	while [ $# -gt 0 ]; do
		case "$1" in
			--strict) strict=1; shift ;;
			--public-only) shift ;;
			*) break ;;
		esac
	done

	LC_ALL=C awk -v stype="$stype" -v strict="$strict" '
		function valid_v4_cidr(tok,   p, n, ip, plen, o, m, i) {
			n = split(tok, p, "/")
			if (n > 2) return 0
			ip = p[1]
			if (n == 2) {
				if (p[2] !~ /^[0-9]+$/) return 0
				plen = p[2] + 0
				if (plen < 0 || plen > 32) return 0
			}
			m = split(ip, o, ".")
			if (m != 4) return 0
			for (i = 1; i <= 4; i++) {
				if (o[i] !~ /^[0-9]+$/ || (length(o[i]) > 1 && substr(o[i], 1, 1) == "0")) return 0
				if (o[i] + 0 > 255) return 0
			}
			return 1
		}
		function valid_v4_range(tok,   r, k) {
			k = split(tok, r, "-")
			if (k == 1) return valid_v4_cidr(tok)
			if (k == 2) return valid_v4_cidr(r[1]) && valid_v4_cidr(r[2]) && index(r[1], "/") == 0 && index(r[2], "/") == 0
			return 0
		}
		function valid_v6(tok,   p, n, plen) {
			n = split(tok, p, "/")
			if (n > 2) return 0
			if (n == 2) {
				if (p[2] !~ /^[0-9]+$/) return 0
				plen = p[2] + 0
				if (plen < 0 || plen > 128) return 0
			}
			return (p[1] ~ /^[0-9a-fA-F:]+$/ && index(p[1], ":") > 0)
		}
		function valid_port(tok,   r, k, lo, hi) {
			k = split(tok, r, "-")
			if (k == 1) {
				if (tok !~ /^[0-9]+$/) return 0
				lo = tok + 0
				return (lo >= 1 && lo <= 65535)
			}
			if (k == 2 && r[1] ~ /^[0-9]+$/ && r[2] ~ /^[0-9]+$/) {
				lo = r[1] + 0; hi = r[2] + 0
				return (lo >= 1 && hi <= 65535 && lo <= hi)
			}
			return 0
		}
		function valid_mac(tok) {
			return (tok ~ /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/)
		}
		{
			sub(/\r/, "")
			sub(/#.*/, "")
			gsub(/[,;\t]+/, " ")
			for (f = 1; f <= NF; f++) {
				tok = $f
				ok = 0
				if (stype == "ipv4_addr") ok = valid_v4_range(tok)
				else if (stype == "ipv6_addr") ok = valid_v6(tok)
				else if (stype == "inet_service") ok = valid_port(tok)
				else if (stype == "ether_addr") ok = valid_mac(tok)
				if (!ok) {
					if (strict == 1) exit 1
					continue
				}
				print tolower(tok)
			}
		}
	' "$@" | LC_ALL=C sort -u
}

acquire_lock() {
	local max_wait="${1:-30}"
	[ "${FLOWPROXY_LOCKED:-0}" = "1" ] && return 0
	mkdir -p "$(dirname "$LOCK_FILE")"
	if command -v flock >/dev/null 2>&1; then
		exec 8>"$LOCK_FILE"
		local wait_cnt=0
		while ! flock -x -n 8 2>/dev/null; do
			if [ "$wait_cnt" -ge "$max_wait" ]; then
				exec 8>&- 2>/dev/null || true
				return 1
			fi
			wait_cnt=$((wait_cnt + 1))
			sleep 1
		done
		FLOWPROXY_LOCK_METHOD="flock"
		FLOWPROXY_LOCKED=1
		return 0
	else
		local wait_cnt=0
		while ! mkdir "${LOCK_FILE}.d" 2>/dev/null; do
			local lock_pid
			lock_pid=$(cat "${LOCK_FILE}.d/pid" 2>/dev/null || true)
			if [ -n "$lock_pid" ] && [ "$lock_pid" != "$$" ] && ! kill -0 "$lock_pid" 2>/dev/null; then
				log_msg warn "Removing stale lock held by dead PID $lock_pid"
				rm -rf "${LOCK_FILE}.d"
				continue
			fi
			if [ "$wait_cnt" -ge "$max_wait" ]; then
				log_msg error "Timed out waiting for lock ${LOCK_FILE}.d"
				return 1
			fi
			wait_cnt=$((wait_cnt + 1))
			sleep 1
		done
		echo "$$" > "${LOCK_FILE}.d/pid"
		FLOWPROXY_LOCK_METHOD="mkdir"
		FLOWPROXY_LOCKED=1
		return 0
	fi
}

release_lock() {
	[ "${FLOWPROXY_LOCKED:-0}" != "1" ] && return 0
	if [ "${FLOWPROXY_LOCK_METHOD:-}" = "flock" ]; then
		flock -u 8 2>/dev/null || true
		exec 8>&- 2>/dev/null || true
	elif [ "${FLOWPROXY_LOCK_METHOD:-}" = "mkdir" ]; then
		rm -f "${LOCK_FILE}.d/pid" 2>/dev/null || true
		rmdir "${LOCK_FILE}.d" 2>/dev/null || true
	fi
	FLOWPROXY_LOCK_METHOD=""
	FLOWPROXY_LOCKED=0
	return 0
}

check_env() {
	if ! command -v nft >/dev/null 2>&1; then
		log_msg error "nftables binary not found"
		return 1
	fi
	return 0
}

_is_router_own_ip() {
	local tip="$1"
	[ -n "$tip" ] || return 1
	case "$tip" in 127.*|0.0.0.0) return 0 ;; esac
	ip -o -4 addr show 2>/dev/null | awk -v tip="$tip" '
		{
			for (i = 3; i <= NF; i++) {
				if ($i == "inet" && (i + 1) <= NF) {
					split($(i + 1), a, "/")
					if (a[1] == tip) { found = 1; exit 0 }
				}
			}
		}
		END { exit(found ? 0 : 1) }
	'
}

_is_router_own_ipv6() {
	local tip
	tip=$(fp_strip_v6_zone "$1" | tr 'A-F' 'a-f')
	[ -n "$tip" ] || return 1
	case "$tip" in ::1|::) return 0 ;; esac
	ip -o -6 addr show 2>/dev/null | awk -v tip="$tip" '
		{
			for (i = 3; i <= NF; i++) {
				if ($i == "inet6" && (i + 1) <= NF) {
					split(tolower($(i + 1)), a, "/")
					if (a[1] == tip) { found = 1; exit 0 }
				}
			}
		}
		END { exit(found ? 0 : 1) }
	'
}

check_config() {
	local proxy_ip proxy_ip6 routing_table
	proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	if [ -z "$proxy_ip" ]; then
		log_msg error "proxy_server_ip_addr not configured"
		return 1
	fi
	if _is_router_own_ip "$proxy_ip"; then
		log_msg error "proxy_server_ip_addr ($proxy_ip) cannot be loopback or router own IP"
		return 1
	fi

	routing_table=$(uci -q get "$UCI_CONFIG.global.routing_table" || true)
	routing_table="${routing_table:-888}"
	if is_reserved_routing_table "$routing_table"; then
		log_msg error "routing_table ($routing_table) is reserved by Linux (0/253/254/255 forbidden)"
		return 1
	fi

	local tcp_enabled udp_enabled
	tcp_enabled=$(uci -q get "$UCI_CONFIG.global.tcp_enabled" || true); tcp_enabled="${tcp_enabled:-1}"
	udp_enabled=$(uci -q get "$UCI_CONFIG.global.udp_enabled" || true); udp_enabled="${udp_enabled:-1}"
	if [ "$tcp_enabled" != "1" ] && [ "$udp_enabled" != "1" ]; then
		log_msg error "Both TCP and UDP diversion are disabled"
		return 1
	fi

	fp_policy_load || {
		log_msg error "Invalid pre-routing policy configuration"
		return 1
	}

	if [ "$FP_IPV6_DIVERT" = "1" ]; then
		proxy_ip6=$(fp_strip_v6_zone "$(uci -q get "$UCI_CONFIG.global.proxy_server_ipv6_addr" || true)")
		if [ -z "$proxy_ip6" ]; then
			log_msg error "ipv6_mode=divert requires proxy_server_ipv6_addr"
			return 1
		fi
		if _is_router_own_ipv6 "$proxy_ip6"; then
			log_msg error "proxy_server_ipv6_addr ($proxy_ip6) cannot be loopback or router own IPv6"
			return 1
		fi
	fi
	return 0
}

resolve_master_iface() {
	local iface="$1"
	if [ -L "/sys/class/net/$iface/master" ]; then
		local master_path master_name
		master_path=$(readlink "/sys/class/net/$iface/master" 2>/dev/null || true)
		master_name=$(basename "$master_path" 2>/dev/null || true)
		[ -n "$master_name" ] && { echo "$master_name"; return; }
	fi
	echo "$iface"
}

detect_iface_by_ip() {
	local target_ip="$1"
	[ -z "$target_ip" ] && return 1

	local matched_dev
	matched_dev=$(ip -o -4 addr show 2>/dev/null | awk -v tip="$target_ip" '
		function ip2int(ip,   a, n) {
			n = split(ip, a, ".")
			if (n != 4) return -1
			return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]
		}
		BEGIN {
			t = ip2int(tip)
			best_plen = -1
			best_dev = ""
		}
		t >= 0 {
			dev = $2
			sub(/@.*/, "", dev)
			if (dev == "lo") next
			for (i = 3; i <= NF; i++) {
				if ($i == "inet" && (i + 1) <= NF) {
					split($(i + 1), cidr, "/")
					addr = ip2int(cidr[1])
					plen = (cidr[2] != "") ? int(cidr[2]) : 32
					if (addr < 0 || plen < 0 || plen > 32) continue
					if (plen == 0) {
						if (plen > best_plen) { best_plen = plen; best_dev = dev }
					} else {
						factor = 2 ^ (32 - plen)
						if (int(t / factor) == int(addr / factor) && plen > best_plen) {
							best_plen = plen; best_dev = dev
						}
					}
				}
			}
		}
		END { if (best_dev != "") print best_dev }
	' || true)
	if [ -n "$matched_dev" ]; then
		echo "$matched_dev"
		return 0
	fi

	local route_line route_dev
	route_line=$(ip -4 route get "$target_ip" 2>/dev/null | head -n 1 || true)
	case "$route_line" in
		*" via "*) ;;
		*)
			route_dev=$(echo "$route_line" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
			if [ -n "$route_dev" ] && [ "$route_dev" != "lo" ]; then
				echo "$route_dev"
				return 0
			fi
			;;
	esac
	return 1
}

resolve_proxy_iface() {
	local conf_iface="${1:-}"
	local proxy_ip="${2:-}"
	[ -z "$conf_iface" ] && conf_iface=$(uci -q get "$UCI_CONFIG.global.interface" || true)
	[ -z "$proxy_ip" ] && proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	conf_iface="${conf_iface:-auto}"

	local resolved=""
	if [ "$conf_iface" = "auto" ]; then
		resolved=$(detect_iface_by_ip "$proxy_ip" || true)
		if [ -z "$resolved" ]; then
			if [ -n "$proxy_ip" ] && [ "${FLOWPROXY_PREVIEW:-0}" != "1" ]; then
				log_msg warn "Unable to auto-detect interface for $proxy_ip, falling back to br-lan"
			fi
			resolved="br-lan"
		fi
	else
		resolved="$conf_iface"
	fi

	resolve_master_iface "$resolved"
}

resolve_neighbor_mac() {
	local tip
	tip=$(fp_strip_v6_zone "${1:-}")
	local iface="${2:-}"
	[ -n "$tip" ] || return 1

	local mac=""
	if [ -r /proc/net/arp ]; then
		mac=$(awk -v tip="$tip" -v ifc="$iface" '
			NR > 1 && $1 == tip && $3 != "0x0" && tolower($4) != "00:00:00:00:00:00" {
				if (ifc == "" || $6 == ifc) {
					print tolower($4)
					exit
				}
			}
		' /proc/net/arp 2>/dev/null || true)
	fi

	if [ -z "$mac" ]; then
		if [ -n "$iface" ]; then
			mac=$(ip neigh show to "$tip" dev "$iface" 2>/dev/null | awk '
				{
					for (i = 1; i < NF; i++) {
						if ($i == "lladdr") { print tolower($(i + 1)); exit }
					}
				}' || true)
		else
			mac=$(ip neigh show to "$tip" 2>/dev/null | awk '
				{
					for (i = 1; i < NF; i++) {
						if ($i == "lladdr") { print tolower($(i + 1)); exit }
					}
				}' || true)
		fi
	fi

	case "$mac" in
		[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f])
			[ "$mac" != "00:00:00:00:00:00" ] || return 1
			printf '%s\n' "$mac"
			return 0
			;;
	esac
	return 1
}

# Suppress ICMP Redirects (prevents client route cache poisoning on fallback)
# and relax strict rp_filter=1 -> 2 on the sidecar interface, restoring on teardown.
apply_iface_sysctls() {
	local iface="$1"
	[ -n "$iface" ] && [ -d "/proc/sys/net/ipv4/conf/$iface" ] || return 0

	if [ -f "$SYSCTL_STATE_FILE" ]; then
		local prev_iface
		prev_iface=$(sed -n 's/^iface=//p' "$SYSCTL_STATE_FILE" 2>/dev/null | head -n 1)
		if [ -n "$prev_iface" ] && [ "$prev_iface" != "$iface" ]; then
			restore_iface_sysctls
		fi
	fi

	if [ ! -f "$SYSCTL_STATE_FILE" ]; then
		local old_redir old_rpf
		old_redir=$(cat "/proc/sys/net/ipv4/conf/$iface/send_redirects" 2>/dev/null || echo "")
		old_rpf=$(cat "/proc/sys/net/ipv4/conf/$iface/rp_filter" 2>/dev/null || echo "")
		{
			printf 'iface=%s\n' "$iface"
			printf 'send_redirects=%s\n' "$old_redir"
			printf 'rp_filter=%s\n' "$old_rpf"
		} > "${SYSCTL_STATE_FILE}.tmp" && mv -f "${SYSCTL_STATE_FILE}.tmp" "$SYSCTL_STATE_FILE"
	fi

	[ -w "/proc/sys/net/ipv4/conf/$iface/send_redirects" ] && \
		echo 0 > "/proc/sys/net/ipv4/conf/$iface/send_redirects" 2>/dev/null || true

	local cur_rpf
	cur_rpf=$(cat "/proc/sys/net/ipv4/conf/$iface/rp_filter" 2>/dev/null || echo 0)
	if [ "$cur_rpf" = "1" ] && [ -w "/proc/sys/net/ipv4/conf/$iface/rp_filter" ]; then
		echo 2 > "/proc/sys/net/ipv4/conf/$iface/rp_filter" 2>/dev/null || true
	fi
}

restore_iface_sysctls() {
	[ -f "$SYSCTL_STATE_FILE" ] || return 0
	local iface old_redir old_rpf
	iface=$(sed -n 's/^iface=//p' "$SYSCTL_STATE_FILE" 2>/dev/null | head -n 1)
	old_redir=$(sed -n 's/^send_redirects=//p' "$SYSCTL_STATE_FILE" 2>/dev/null | head -n 1)
	old_rpf=$(sed -n 's/^rp_filter=//p' "$SYSCTL_STATE_FILE" 2>/dev/null | head -n 1)

	if [ -n "$iface" ] && [ -d "/proc/sys/net/ipv4/conf/$iface" ]; then
		[ -n "$old_redir" ] && [ -w "/proc/sys/net/ipv4/conf/$iface/send_redirects" ] && \
			echo "$old_redir" > "/proc/sys/net/ipv4/conf/$iface/send_redirects" 2>/dev/null || true
		[ -n "$old_rpf" ] && [ -w "/proc/sys/net/ipv4/conf/$iface/rp_filter" ] && \
			echo "$old_rpf" > "/proc/sys/net/ipv4/conf/$iface/rp_filter" 2>/dev/null || true
	fi
	rm -f "$SYSCTL_STATE_FILE"
}

# Coordinate ZTE NPU hardware flowtable offload (nf_flow_table -> fnoffload.ko -> npu.ko)
# so domestic IPv4/IPv6 bypass flows and sidecar WAN tunnels achieve 2.5G/10G 0-CPU offload.
sync_npu_fw4_offload() {
	local assist
	assist=$(uci -q get "$UCI_CONFIG.global.npu_offload_assist" || true)
	[ "${assist:-1}" = "1" ] || return 0

	local npu_ready=0 p
	for p in /sys/bus/platform/devices/*.ethernet/offload_info; do
		[ -r "$p" ] || continue
		if grep -q 'ready=1' "$p" 2>/dev/null; then
			npu_ready=1
			break
		fi
	done
	[ "$npu_ready" = "1" ] || return 0

	local fw_sw fw_hw
	fw_sw=$(uci -q get firewall.@defaults[0].flow_offloading || echo 0)
	fw_hw=$(uci -q get firewall.@defaults[0].flow_offloading_hw || echo 0)
	if [ "$fw_sw" != "1" ] || [ "$fw_hw" != "1" ]; then
		log_msg info "ZTE NPU hardware offload detected (ready=1); enabling fw4 flow_offloading_hw"
		uci -q set firewall.@defaults[0].flow_offloading='1' || return 0
		uci -q set firewall.@defaults[0].flow_offloading_hw='1' || return 0
		uci -q commit firewall || return 0
		_exec_clean_fd /etc/init.d/firewall reload >/dev/null 2>&1 || true
	fi
}

_run_probe_cmd() {
	if [ -n "${FP_GUARD_LOOP:-}" ]; then
		[ "${STOP_REQUESTED:-0}" -eq 1 ] && return 1
		"$@" >/dev/null 2>&1 &
		SLEEP_PID=$!
		local ret=0
		wait "$SLEEP_PID" 2>/dev/null || ret=$?
		SLEEP_PID=""
		[ "${STOP_REQUESTED:-0}" -eq 1 ] && return 1
		return $ret
	else
		"$@" >/dev/null 2>&1
		return $?
	fi
}

iface_supports_arp() {
	local iface="$1"
	[ -d "/sys/class/net/$iface" ] || return 1
	local flags=""
	IFS= read -r flags < "/sys/class/net/$iface/flags" 2>/dev/null || flags=""
	[ -z "$flags" ] && return 0
	if [ $((flags & 0x98)) -ne 0 ]; then
		return 1
	fi
	return 0
}

check_proxy_alive() {
	local ip="$1"
	local iface="$2"
	[ -n "$ip" ] && [ -n "$iface" ] || return 1

	if iface_supports_arp "$iface"; then
		if command -v arping >/dev/null 2>&1; then
			_run_probe_cmd arping -f -q -c 2 -w 2 -I "$iface" "$ip" && return 0
			return 1
		fi

		_run_probe_cmd ping -c 1 -W 1 -I "$iface" "$ip" && return 0
		ip neigh flush to "$ip" dev "$iface" >/dev/null 2>&1 || true
		_run_probe_cmd ping -c 1 -W 1 -I "$iface" "$ip" || true
		if ip neigh show to "$ip" dev "$iface" 2>/dev/null | grep -qE "REACHABLE|DELAY|PROBE"; then
			return 0
		fi
		return 1
	fi

	_run_probe_cmd ping -c 1 -W 1 -I "$iface" "$ip" && return 0
	return 1
}

check_proxy_alive_v6() {
	local ip6
	ip6=$(fp_strip_v6_zone "$1")
	local iface="$2"
	[ -n "$ip6" ] && [ -n "$iface" ] || return 1

	_run_probe_cmd ping -6 -c 1 -W 1 -I "$iface" "$ip6" && return 0
	if ip -6 neigh show to "$ip6" dev "$iface" 2>/dev/null | grep -qE "REACHABLE|DELAY|PROBE"; then
		return 0
	fi
	return 1
}

write_health_status() {
	local state="$1"
	local paused="${2:-0}"
	local bad="${3:-0}"
	local good="${4:-0}"
	local now="${5:-}"
	[ -n "$now" ] || now=$(date +%s)
	[ -d /tmp/flowproxy ] || mkdir -p /tmp/flowproxy
	printf '{"state":"%s","paused":%s,"failures":%s,"successes":%s,"checked_at":%s}\n' \
		"$state" "$paused" "$bad" "$good" "$now" > "${HEALTH_JSON_FILE}.next"
	mv -f "${HEALTH_JSON_FILE}.next" "$HEALTH_JSON_FILE"
}

compute_adblock_sig() {
	{
		printf 'urls=%s\n' "$(uci -q get "$UCI_CONFIG.global.adblock_urls" || true)"
		printf 'resp=%s\n' "$(uci -q get "$UCI_CONFIG.global.adblock_response" || true)"
		printf 'allow=%s\n' "$(uci -q get "$UCI_CONFIG.global.adblock_whitelist" || true)"
		printf 'block=%s\n' "$(uci -q get "$UCI_CONFIG.global.adblock_custom_domains" || true)"
		ls -ln /tmp/flowproxy/adblock-src/src_*.txt 2>/dev/null | awk '{print $5, $6, $7, $8, $9}'
	} | { md5sum 2>/dev/null || cat; }
}

write_adblock_sig() {
	mkdir -p /tmp/flowproxy
	compute_adblock_sig > "${ADBLOCK_SIG_FILE}.next.$$" 2>/dev/null && \
		mv -f "${ADBLOCK_SIG_FILE}.next.$$" "$ADBLOCK_SIG_FILE" || \
		rm -f "${ADBLOCK_SIG_FILE}.next.$$"
}

ensure_adblock_compiled() {
	local ab_en
	ab_en=$(uci -q get "$UCI_CONFIG.global.adblock_enabled" || true)
	[ "${ab_en:-0}" = "1" ] || return 0
	[ -x "$FP_ENGINE_BIN" ] || return 0

	local cur_sig old_sig=""
	cur_sig=$(compute_adblock_sig)
	[ -f "$ADBLOCK_SIG_FILE" ] && old_sig=$(cat "$ADBLOCK_SIG_FILE" 2>/dev/null || true)

	# Reuse active FPAB image in tmpfs shared memory only when rules & custom domains signature matches
	local st_json
	st_json=$("$FP_ENGINE_BIN" npu-status 2>/dev/null || true)
	case "$st_json" in
		*'"adblock_storage":"tmpfs"'*)
			if [ -n "$cur_sig" ] && [ "$cur_sig" = "$old_sig" ]; then
				return 0
			fi
			;;
	esac

	mkdir -p /tmp/flowproxy
	local allow_f="/tmp/flowproxy/ab-custom-allow.$$"
	local block_f="/tmp/flowproxy/ab-custom-block.$$"
	{ uci -q get "$UCI_CONFIG.global.adblock_whitelist" || true; } | tr ' ' '\n' > "$allow_f"
	{ uci -q get "$UCI_CONFIG.global.adblock_custom_domains" || true; } | tr ' ' '\n' > "$block_f"

	set -- --allow "$allow_f" --block "$block_f"
	for f in /tmp/flowproxy/adblock-src/*.txt; do
		[ -f "$f" ] && set -- "$@" "$f"
	done
	if "$FP_ENGINE_BIN" adblock-compile "$@" >/dev/null 2>&1; then
		printf '%s\n' "$cur_sig" > "$ADBLOCK_SIG_FILE"
	fi
	rm -f "$allow_f" "$block_f"
}

reload_or_start_dns_daemon() {
	local pid=""
	if [ -s /tmp/flowproxy/dns.ready ]; then
		pid=$(cat /tmp/flowproxy/dns.ready 2>/dev/null || true)
	fi
	case "$pid" in
		''|*[!0-9]*) pid="" ;;
		*) kill -0 "$pid" 2>/dev/null || pid="" ;;
	esac

	if [ -n "$pid" ]; then
		kill -HUP "$pid" 2>/dev/null && return 0
	fi
	_exec_clean_fd /etc/init.d/flowproxy-dns start >/dev/null 2>&1 && _wait_dns_ready
}

generate_nft_cache() {
	local out_file="${1:-$NFT_CONF}"
	local conf_level
	conf_level=$(uci -q get "$UCI_CONFIG.global.log_level" || true)
	conf_level="${conf_level:-info}"

	mkdir -p "$(dirname "$out_file")" /tmp/flowproxy
	if [ ! -x "$GENERATE_SCRIPT" ]; then
		log_msg error "Generator script $GENERATE_SCRIPT not found or not executable"
		return 1
	fi

	local err_file="/tmp/flowproxy/gen_err.$$.tmp"
	local tmp_nft="${out_file}.next.$$"
	local ret=0
	FLOWPROXY_LOG_LEVEL="$conf_level" FLOWPROXY_OUTPUT_FILE="$tmp_nft" "$GENERATE_SCRIPT" >/dev/null 2>"$err_file" || ret=$?

	if [ "$ret" -eq 0 ] && [ -s "$tmp_nft" ]; then
		if ! nft -c -f "$tmp_nft" 2>>"$err_file"; then
			ret=1
		fi
	else
		ret=1
	fi

	if [ -s "$err_file" ]; then
		local line
		while IFS= read -r line; do
			if [ "$ret" -ne 0 ]; then
				log_msg error "nft-gen: $line"
			else
				log_msg debug "nft-gen: $line"
			fi
		done < "$err_file"
	fi
	rm -f "$err_file"

	if [ "$ret" -eq 0 ]; then
		mv -f "$tmp_nft" "$out_file"
		return 0
	fi
	rm -f "$tmp_nft"
	log_msg error "Failed to generate or validate nftables configuration"
	return 1
}

_wait_dns_ready() {
	local tries=0
	while [ "$tries" -lt 50 ]; do
		if [ -s /tmp/flowproxy/dns.ready ]; then
			local pid
			pid=$(cat /tmp/flowproxy/dns.ready 2>/dev/null || true)
			case "$pid" in
				''|*[!0-9]*) ;;
				*) kill -0 "$pid" 2>/dev/null && return 0 ;;
			esac
		fi
		usleep 100000 2>/dev/null || {
			sleep 1
			tries=$((tries + 9))
		}
		tries=$((tries + 1))
	done
	return 1
}

apply_nft_rules() {
	fp_policy_load || {
		log_msg error "Invalid pre-routing policy"
		return 1
	}
	mkdir -p /tmp/flowproxy

	if [ "$FP_ADBLOCK" = "1" ]; then
		ensure_adblock_compiled
	elif [ -x "$FP_ENGINE_BIN" ]; then
		rm -f "$ADBLOCK_SIG_FILE"
		"$FP_ENGINE_BIN" seddr-scrub --adblock-only >/dev/null 2>&1 || true
	fi

	local had_dns=0
	[ -s /tmp/flowproxy/dns.ready ] && had_dns=1

	if [ "$FP_DNS_BRIDGE_ACTIVE" = "1" ]; then
		fp_dns_config > /tmp/flowproxy/dns.next.conf
		if ! /usr/sbin/flowproxy-dns /tmp/flowproxy/dns.next.conf --check; then
			rm -f /tmp/flowproxy/dns.next.conf
			log_msg error "flowproxy-dns configuration validation failed"
			return 1
		fi
	else
		rm -f /tmp/flowproxy/dns.next.conf
		[ "$had_dns" = "0" ] || _exec_clean_fd /etc/init.d/flowproxy-dns stop >/dev/null 2>&1 || true
	fi

	local staged="/tmp/flowproxy/nft.staged.$$"
	if ! generate_nft_cache "$staged" || ! nft -f "$staged"; then
		rm -f "$staged" /tmp/flowproxy/dns.next.conf
		log_msg error "Atomic nftables rule application failed; existing rules retained"
		return 1
	fi
	mv -f "$staged" "$NFT_CONF"

	if [ "$FP_DNS_BRIDGE_ACTIVE" = "1" ]; then
		mv -f /tmp/flowproxy/dns.next.conf /tmp/flowproxy/dns.conf
		if ! reload_or_start_dns_daemon; then
			log_msg error "DNS bridge helper did not become ready"
			return 1
		fi
	fi

	return 0
}

restore_nft_rules() {
	# Always regenerate fresh (<25 ms) so rotated PPPoE IPv6 LAN prefixes and sidecar L2 MACs are current
	apply_nft_rules
}

add_route() {
	local proxy_ip proxy_ip6 interface traffic_mark routing_table rule_priority
	proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	proxy_ip6=$(fp_strip_v6_zone "$(uci -q get "$UCI_CONFIG.global.proxy_server_ipv6_addr" || true)")
	interface=$(resolve_proxy_iface "" "$proxy_ip")
	traffic_mark=$(normalize_mark "$(uci -q get "$UCI_CONFIG.global.traffic_mark" || true)")
	routing_table=$(uci -q get "$UCI_CONFIG.global.routing_table" || true); routing_table="${routing_table:-888}"
	rule_priority=$(uci -q get "$UCI_CONFIG.global.rule_priority" || true); rule_priority="${rule_priority:-10000}"

	if is_reserved_routing_table "$routing_table"; then
		log_msg error "Refusing reserved routing table ID: $routing_table"
		return 1
	fi

	fp_policy_load || return 1
	delete_route "quiet"
	apply_iface_sysctls "$interface"

	log_msg info "Setting up routing table $routing_table and rule for mark $traffic_mark (priority $rule_priority, dev $interface, ipv6=$FP_IPV6_MODE)..."

	while ip -4 rule del fwmark "$traffic_mark" lookup "$routing_table" 2>/dev/null; do :; done
	ip -4 route flush table "$routing_table" 2>/dev/null || true

	local err
	if ! err=$(ip -4 route add default via "$proxy_ip" dev "$interface" table "$routing_table" 2>&1); then
		if ip link show dev "$interface" >/dev/null 2>&1 &&
		   err=$(ip -4 route add default via "$proxy_ip" dev "$interface" table "$routing_table" onlink 2>&1); then
			log_msg warn "Added IPv4 route with onlink flag while $interface subnet is settling"
		else
			rm -f "$MARK_FILE"
			log_msg error "Failed to add IPv4 route via $proxy_ip dev $interface: $err"
			return 1
		fi
	fi

	local v6_active=0
	if [ "$FP_IPV6_DIVERT" = "1" ] && [ -n "$proxy_ip6" ]; then
		while ip -6 rule del fwmark "$traffic_mark" lookup "$routing_table" 2>/dev/null; do :; done
		ip -6 route flush table "$routing_table" 2>/dev/null || true
		if ! err=$(ip -6 route add default via "$proxy_ip6" dev "$interface" table "$routing_table" 2>&1); then
			if ! err=$(ip -6 route add default via "$proxy_ip6" dev "$interface" table "$routing_table" onlink 2>&1); then
				delete_route "quiet"
				log_msg error "Failed to add IPv6 route via $proxy_ip6 dev $interface: $err"
				return 1
			fi
		fi
		v6_active=1
	fi

	echo "$traffic_mark:$routing_table:$rule_priority:$v6_active" > "$MARK_FILE"
	if ! err=$(ip -4 rule add fwmark "$traffic_mark" lookup "$routing_table" priority "$rule_priority" 2>&1); then
		log_msg error "Failed to add IPv4 ip rule: $err"
		delete_route "quiet"
		rm -f "$MARK_FILE"
		return 1
	fi

	if [ "$v6_active" = "1" ]; then
		if ! err=$(ip -6 rule add fwmark "$traffic_mark" lookup "$routing_table" priority "$rule_priority" 2>&1); then
			log_msg error "Failed to add IPv6 ip rule: $err"
			delete_route "quiet"
			rm -f "$MARK_FILE"
			return 1
		fi
	fi

	log_msg info "Route active: v4=$proxy_ip v6=${proxy_ip6:-off} dev=$interface table=$routing_table mark=$traffic_mark"
	return 0
}

delete_route() {
	local quiet="${1:-}"
	local old_mark="" old_table="" old_prio=""

	if [ -f "$MARK_FILE" ]; then
		local saved_val
		saved_val=$(cat "$MARK_FILE" 2>/dev/null || true)
		old_mark=$(echo "$saved_val" | cut -d':' -f1)
		old_table=$(echo "$saved_val" | cut -d':' -f2)
		old_prio=$(echo "$saved_val" | cut -d':' -f3)
		[ "$quiet" != "quiet" ] && rm -f "$MARK_FILE"
	fi

	local curr_mark curr_table curr_prio
	curr_mark=$(normalize_mark "$(uci -q get "$UCI_CONFIG.global.traffic_mark" || true)")
	curr_table=$(uci -q get "$UCI_CONFIG.global.routing_table" || true); curr_table="${curr_table:-888}"
	curr_prio=$(uci -q get "$UCI_CONFIG.global.rule_priority" || true); curr_prio="${curr_prio:-10000}"

	[ "$quiet" != "quiet" ] && log_msg info "Cleaning up FlowProxy policy routes..."

	_safe_del_rule() {
		local m="$1" t="$2" p="$3"
		[ -z "$m" ] || [ -z "$t" ] && return
		is_reserved_routing_table "$t" && return
		[ -n "$p" ] && while ip -4 rule del fwmark "$m" lookup "$t" priority "$p" 2>/dev/null; do :; done
		while ip -4 rule del fwmark "$m" lookup "$t" 2>/dev/null; do :; done
		ip -4 route flush table "$t" 2>/dev/null || true

		[ -n "$p" ] && while ip -6 rule del fwmark "$m" lookup "$t" priority "$p" 2>/dev/null; do :; done
		while ip -6 rule del fwmark "$m" lookup "$t" 2>/dev/null; do :; done
		ip -6 route flush table "$t" 2>/dev/null || true
	}

	_safe_del_rule "$old_mark" "$old_table" "$old_prio"
	if [ "$old_mark" != "$curr_mark" ] || [ "$old_table" != "$curr_table" ] || [ "$old_prio" != "$curr_prio" ]; then
		_safe_del_rule "$curr_mark" "$curr_table" "$curr_prio"
	fi
}

delete_nft() {
	nft delete table inet flowproxy 2>/dev/null || true
	log_msg info "Removed nftables table 'flowproxy'"
}

_norm_server_list() {
	local raw="${1:-}"
	local out="" s
	for s in $(echo "$raw" | tr ',' ' '); do
		[ -n "$s" ] && out="${out:+$out }$s"
	done
	echo "$out"
}

_is_local_port_listening() {
	local port="$1"
	case "$port" in ''|*[!0-9]*) return 1 ;; esac
	[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1

	[ "$port" -eq 5533 ] && return 1
	local dnsmasq_port
	dnsmasq_port=$(uci -q get dhcp.@dnsmasq[0].port || true)
	dnsmasq_port="${dnsmasq_port:-53}"
	[ "$port" -eq "$dnsmasq_port" ] && return 1

	if [ "$port" -eq 5353 ]; then
		if pidof umdns avahi-daemon mdnsd >/dev/null 2>&1 &&
		   ! pidof smartdns mosdns AdGuardHome chinadns-ng dnsproxy dnscrypt-proxy unbound https-dns-proxy sing-box xray clash mihomo >/dev/null 2>&1; then
			return 1
		fi
	fi

	if [ -n "${FP_MOCK_LISTEN_PORTS:-}" ]; then
		case " $FP_MOCK_LISTEN_PORTS " in *" $port "*) return 0 ;; *) return 1 ;; esac
	fi

	local hex_port f
	hex_port=$(printf '%04X' "$port")

	for f in /proc/net/udp /proc/net/udp6; do
		[ -r "$f" ] || continue
		if awk -v hp="$hex_port" '
			FNR > 1 {
				split($2, a, ":")
				if (toupper(a[2]) == hp) { found = 1; exit 0 }
			}
			END { exit(found ? 0 : 1) }
		' "$f" 2>/dev/null; then
			return 0
		fi
	done

	for f in /proc/net/tcp /proc/net/tcp6; do
		[ -r "$f" ] || continue
		if awk -v hp="$hex_port" '
			FNR > 1 && toupper($4) == "0A" {
				split($2, a, ":")
				if (toupper(a[2]) == hp) { found = 1; exit 0 }
			}
			END { exit(found ? 0 : 1) }
		' "$f" 2>/dev/null; then
			return 0
		fi
	done

	return 1
}

_sanitize_dns_servers() {
	local raw="${1:-}"
	local strip_proxy="${2:-0}"
	local proxy_ip proxy_ip6 proxy_port
	proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	proxy_ip6=$(fp_strip_v6_zone "$(uci -q get "$UCI_CONFIG.global.proxy_server_ipv6_addr" || true)")
	proxy_port=$(uci -q get "$UCI_CONFIG.global.proxy_server_dns_port" || true); proxy_port="${proxy_port:-53}"

	FP_CLEAN_SERVERS=""
	FP_DROPPED_SERVERS=0
	FP_HAS_GLOBAL_SERVER=0

	local s target host port is_scoped
	for s in $(echo "$raw" | tr ',' ' '); do
		[ -n "$s" ] || continue
		is_scoped=0
		target="$s"
		case "$s" in
			/*/*)
				is_scoped=1
				target="${s##*/}"
				if [ -z "$target" ] || [ "$target" = "#" ]; then
					FP_CLEAN_SERVERS="${FP_CLEAN_SERVERS:+$FP_CLEAN_SERVERS }$s"
					continue
				fi
				;;
		esac

		host="$target"
		port="53"
		case "$target" in
			*#*)
				host="${target%%#*}"
				port="${target#*#}"
				;;
			[0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*)
				host="${target%%:*}"
				port="${target#*:}"
				[ "$is_scoped" = "0" ] && s="${host}#${port}"
				;;
		esac
		host=$(fp_strip_v6_zone "$host")

		if { [ "$host" = "127.0.0.1" ] || [ "$host" = "::1" ]; } && [ "$port" = "5533" ]; then
			FP_DROPPED_SERVERS=1
			continue
		fi

		case "$host" in
			127.*|::1|0.0.0.0|::)
				if ! _is_local_port_listening "$port"; then
					FP_DROPPED_SERVERS=1
					continue
				fi
				;;
		esac

		if [ "$strip_proxy" = "1" ]; then
			if { [ -n "$proxy_ip" ] && [ "$host" = "$proxy_ip" ]; } ||
			   { [ -n "$proxy_ip6" ] && [ "$(printf '%s' "$host" | tr 'A-F' 'a-f')" = "$(printf '%s' "$proxy_ip6" | tr 'A-F' 'a-f')" ]; }; then
				if [ "$port" = "$proxy_port" ] || [ "$port" = "53" ] || [ "$port" = "5353" ]; then
					FP_DROPPED_SERVERS=1
					continue
				fi
			fi
		fi

		FP_CLEAN_SERVERS="${FP_CLEAN_SERVERS:+$FP_CLEAN_SERVERS }$s"
		[ "$is_scoped" = "0" ] && FP_HAS_GLOBAL_SERVER=1
	done
}

_write_dns_backup_state() {
	local noresolv="${1:-}"
	local dns_redirect="${2:-}"
	local servers_csv="${3:-}"
	mkdir -p "$(dirname "$DNS_BACKUP_FILE")"
	{
		printf 'noresolv=%s\n' "$noresolv"
		printf 'dns_redirect=%s\n' "$dns_redirect"
		printf 'servers=%s\n' "$servers_csv"
	} > "${DNS_BACKUP_FILE}.tmp" || return 1
	mv -f "${DNS_BACKUP_FILE}.tmp" "$DNS_BACKUP_FILE"
}

_migrate_legacy_dns_backup() {
	if [ ! -f "$DNS_BACKUP_FILE" ] && uci -q get "$UCI_CONFIG.dns_backup" >/dev/null; then
		local noresolv dns_redirect servers servers_csv
		noresolv=$(uci -q get "$UCI_CONFIG.dns_backup.noresolv" || true)
		dns_redirect=$(uci -q get "$UCI_CONFIG.dns_backup.dns_redirect" || true)
		servers=$(uci -q get "$UCI_CONFIG.dns_backup.servers" || true)

		_sanitize_dns_servers "$servers" "1"
		if [ "$noresolv" = "1" ] && [ "$FP_HAS_GLOBAL_SERVER" = "0" ] &&
		   [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; then
			log_msg warn "Sanitized poisoned legacy dns_backup ($servers); resetting backup to default WAN DNS"
			noresolv=""
			dns_redirect="1"
			FP_CLEAN_SERVERS=""
		fi
		servers_csv=$(echo "$FP_CLEAN_SERVERS" | tr ' ' ',')
		_write_dns_backup_state "$noresolv" "$dns_redirect" "$servers_csv" || true
		uci -q delete "$UCI_CONFIG.dns_backup" || true
		uci commit "$UCI_CONFIG" 2>/dev/null || true
	fi
}

_has_dns_backup() {
	_migrate_legacy_dns_backup
	[ -f "$DNS_BACKUP_FILE" ]
}

_read_dns_backup_field() {
	local key="$1"
	[ -f "$DNS_BACKUP_FILE" ] || return 0
	sed -n "s/^${key}=//p" "$DNS_BACKUP_FILE" | head -n 1
}

_backup_dns_if_needed() {
	_migrate_legacy_dns_backup
	if [ ! -f "$DNS_BACKUP_FILE" ]; then
		local old_noresolv old_dns_redirect old_servers servers_csv
		old_noresolv=$(uci -q get dhcp.@dnsmasq[0].noresolv || true)
		old_dns_redirect=$(uci -q get dhcp.@dnsmasq[0].dns_redirect || true)
		old_servers=$({ uci -q get dhcp.@dnsmasq[0].server || true; } | tr '\n ' ',,' | sed 's/,,*/,/g; s/^,//; s/,$//')

		_sanitize_dns_servers "$old_servers" "1"
		if [ "$FP_DROPPED_SERVERS" = "1" ] && [ "$FP_HAS_GLOBAL_SERVER" = "0" ] &&
		   [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; then
			log_msg warn "Detected stale/hijacked DNS ($old_servers) before backup; using clean WAN DNS baseline"
			old_noresolv=""
			if [ -z "$old_dns_redirect" ] || [ "$old_dns_redirect" = "0" ]; then
				old_dns_redirect="1"
			fi
		elif [ "$old_noresolv" = "1" ] && [ "$FP_HAS_GLOBAL_SERVER" = "0" ] &&
		     [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; then
			log_msg warn "Detected orphaned noresolv=1 with no upstream server before backup; using clean WAN DNS baseline"
			old_noresolv=""
			if [ -z "$old_dns_redirect" ] || [ "$old_dns_redirect" = "0" ]; then
				old_dns_redirect="1"
			fi
		fi

		servers_csv=$(echo "$FP_CLEAN_SERVERS" | tr ' ' ',')
		log_msg debug "Backing up DNS: noresolv=${old_noresolv:-unset}, redirect=${old_dns_redirect:-unset}, servers=${servers_csv:-empty}"
		_write_dns_backup_state "$old_noresolv" "$old_dns_redirect" "$servers_csv" || return 1
	fi
	return 0
}

_apply_dnsmasq_config() {
	local target_noresolv="${1:-}"
	local target_redirect="${2:-}"
	local target_servers_norm="${3:-}"
	local delete_redirect_if_empty="${4:-0}"
	local delete_noresolv_if_empty="${5:-0}"

	local cur_noresolv cur_redirect cur_servers
	cur_noresolv=$(uci -q get dhcp.@dnsmasq[0].noresolv || true)
	cur_redirect=$(uci -q get dhcp.@dnsmasq[0].dns_redirect || true)
	cur_servers=$(_norm_server_list "$(uci -q get dhcp.@dnsmasq[0].server || true)")

	local noresolv_match=0
	if [ "$delete_noresolv_if_empty" = "1" ] && [ -z "$target_noresolv" ]; then
		[ -z "$cur_noresolv" ] && noresolv_match=1
	else
		[ "$cur_noresolv" = "$target_noresolv" ] && noresolv_match=1
	fi

	local redirect_match=0
	if [ "$delete_redirect_if_empty" = "1" ] && [ -z "$target_redirect" ]; then
		[ -z "$cur_redirect" ] && redirect_match=1
	else
		[ "$cur_redirect" = "$target_redirect" ] && redirect_match=1
	fi

	if [ "$noresolv_match" = "1" ] && [ "$redirect_match" = "1" ] && [ "$cur_servers" = "$target_servers_norm" ]; then
		log_msg debug "DNS configuration already matches target, skipping dnsmasq restart"
		return 0
	fi

	if [ -n "$target_noresolv" ]; then
		uci set dhcp.@dnsmasq[0].noresolv="$target_noresolv"
	elif [ "$delete_noresolv_if_empty" = "1" ]; then
		uci -q delete dhcp.@dnsmasq[0].noresolv || true
	else
		uci set dhcp.@dnsmasq[0].noresolv="0"
	fi

	if [ -n "$target_redirect" ]; then
		uci set dhcp.@dnsmasq[0].dns_redirect="$target_redirect"
	elif [ "$delete_redirect_if_empty" = "1" ]; then
		uci -q delete dhcp.@dnsmasq[0].dns_redirect || true
	fi

	uci -q delete dhcp.@dnsmasq[0].server || true
	if [ -n "$target_servers_norm" ]; then
		local s
		for s in $target_servers_norm; do
			[ -n "$s" ] && uci add_list dhcp.@dnsmasq[0].server="$s"
		done
	fi

	uci commit dhcp || return 1
	_exec_clean_fd /etc/init.d/dnsmasq restart >/dev/null 2>&1
}

setup_dns() {
	local enabled dns_proxy_enabled proxy_server_dns_port proxy_server_ip_addr
	enabled=$(uci -q get "$UCI_CONFIG.global.enabled" || true)
	if [ "${enabled:-0}" != "1" ]; then
		cleanup_dns
		return $?
	fi

	fp_policy_load || return 1
	dns_proxy_enabled=$(uci -q get "$UCI_CONFIG.global.dns_proxy_enabled" || true)
	proxy_server_dns_port=$(uci -q get "$UCI_CONFIG.global.proxy_server_dns_port" || true); proxy_server_dns_port="${proxy_server_dns_port:-53}"
	proxy_server_ip_addr=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)

	if [ "${dns_proxy_enabled:-0}" != "1" ] && [ "$FP_DNS_BRIDGE_ACTIVE" != "1" ]; then
		cleanup_dns
		return $?
	fi

	local dns_target=""
	if [ "$FP_DNS_BRIDGE_ACTIVE" = "1" ]; then
		dns_target="127.0.0.1#5533"
	else
		[ -z "$proxy_server_ip_addr" ] && { log_msg error "proxy_server_ip_addr not configured, cannot setup DNS"; return 1; }
		dns_target="${proxy_server_ip_addr}#${proxy_server_dns_port}"
	fi

	log_msg info "Setting DNS upstream to $dns_target"
	_backup_dns_if_needed || return 1
	_apply_dnsmasq_config "1" "0" "$dns_target" "0" "0"
}

restore_dnsmasq_from_backup() {
	if _has_dns_backup; then
		log_msg info "Restoring original DNS configuration to dnsmasq..."
		local noresolv dns_redirect servers
		noresolv=$(_read_dns_backup_field "noresolv")
		dns_redirect=$(_read_dns_backup_field "dns_redirect")
		servers=$(_read_dns_backup_field "servers")

		_sanitize_dns_servers "$servers" "0"
		if [ "$FP_HAS_GLOBAL_SERVER" = "0" ] && [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; then
			if [ "$FP_DROPPED_SERVERS" = "1" ] || [ "$noresolv" = "1" ]; then
				log_msg warn "Backed-up DNS had dead/missing upstream (${servers:-none}); restoring clean WAN DNS defaults"
				noresolv=""
				if [ -z "$dns_redirect" ] || [ "$dns_redirect" = "0" ]; then
					dns_redirect="1"
				fi
			fi
		fi

		log_msg debug "Restoring DNS values: noresolv=${noresolv:-unset}, redirect=${dns_redirect:-unset}, servers=${FP_CLEAN_SERVERS:-empty}"
		_apply_dnsmasq_config "$noresolv" "$dns_redirect" "$FP_CLEAN_SERVERS" "1" "1" || return 1
	fi
	return 0
}

cleanup_dns() {
	if _has_dns_backup; then
		restore_dnsmasq_from_backup || return 1
		rm -f "$DNS_BACKUP_FILE"
	else
		local cur_noresolv cur_redirect cur_servers
		cur_noresolv=$(uci -q get dhcp.@dnsmasq[0].noresolv || true)
		cur_redirect=$(uci -q get dhcp.@dnsmasq[0].dns_redirect || true)
		cur_servers=$(_norm_server_list "$(uci -q get dhcp.@dnsmasq[0].server || true)")

		_sanitize_dns_servers "$cur_servers" "1"
		if [ "$FP_DROPPED_SERVERS" = "1" ] ||
		   { [ "$cur_noresolv" = "1" ] && [ "$FP_HAS_GLOBAL_SERVER" = "0" ] && [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; }; then
			local target_noresolv="$cur_noresolv"
			local target_redirect="$cur_redirect"
			if [ "$FP_HAS_GLOBAL_SERVER" = "0" ] && [ -z "$(uci -q get dhcp.@dnsmasq[0].serversfile || true)" ]; then
				target_noresolv=""
				if [ -z "$target_redirect" ] || [ "$target_redirect" = "0" ]; then
					target_redirect="1"
				fi
			fi
			log_msg warn "Healing residual hijacked/dead DNS in dnsmasq (was: noresolv=${cur_noresolv:-unset}, servers=${cur_servers:-empty})"
			_apply_dnsmasq_config "$target_noresolv" "$target_redirect" "$FP_CLEAN_SERVERS" "1" "1" || return 1
		fi
	fi

	if uci -q get "$UCI_CONFIG.dns_backup" >/dev/null; then
		uci -q delete "$UCI_CONFIG.dns_backup" || true
		uci commit "$UCI_CONFIG" 2>/dev/null || true
	fi
	return 0
}

# Single deduplicated fallback plane transition (replaces 3 former duplicate blocks).
# dns_mode: "keep_backup" (hot-degrade), "cleanup" (full stop), "preserve_dns" (restart).
enter_direct_fallback_plane() {
	local dns_mode="${1:-keep_backup}"
	_exec_clean_fd /etc/init.d/flowproxy-dns stop >/dev/null 2>&1 || true
	delete_route "quiet"
	delete_nft
	restore_iface_sysctls

	case "$dns_mode" in
		preserve_dns) ;;
		keep_backup)
			local dns_proxy_enabled
			dns_proxy_enabled=$(uci -q get "$UCI_CONFIG.global.dns_proxy_enabled" || true)
			if [ "${dns_proxy_enabled:-0}" = "1" ] || [ "${FP_DNS_BRIDGE_ACTIVE:-0}" = "1" ]; then
				_backup_dns_if_needed || return 1
				restore_dnsmasq_from_backup || return 1
			else
				cleanup_dns || true
			fi
			;;
		cleanup|*)
			cleanup_dns || log_msg warn "cleanup_dns reported an error while stopping"
			;;
	esac
	return 0
}

do_degrade() {
	local reason="${1:-device}"
	local proxy_ip
	proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	log_msg warn "Health check ($reason) failed for ${proxy_ip:-unknown}; hot-degrading FlowProxy to direct mode..."
	fp_policy_load || true
	mkdir -p /tmp/flowproxy
	printf '%s\n' "$reason" > "$PAUSE_REASON_FILE"
	touch "$DEGRADED_FILE"
	enter_direct_fallback_plane "keep_backup" || true
	log_msg warn "FlowProxy hot-degraded to direct mode (monitoring remains active)"
	return 0
}

do_recover() {
	local proxy_ip
	proxy_ip=$(uci -q get "$UCI_CONFIG.global.proxy_server_ip_addr" || true)
	log_msg info "Health checks recovered for ${proxy_ip:-unknown}; restoring FlowProxy..."
	restore_nft_rules || return 1
	if ! add_route; then
		enter_direct_fallback_plane "keep_backup" || true
		return 1
	fi
	if ! setup_dns; then
		enter_direct_fallback_plane "keep_backup" || true
		return 1
	fi
	rm -f "$DEGRADED_FILE" "$PAUSE_REASON_FILE"
	log_msg info "FlowProxy hot-recovered to active diversion mode"
	return 0
}
