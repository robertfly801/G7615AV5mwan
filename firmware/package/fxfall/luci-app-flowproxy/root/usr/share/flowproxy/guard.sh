#!/bin/sh
# FlowProxy v2.0 Dual-Stack Watchdog & Self-Healing Daemon
# Monitors IPv4 + IPv6 sidecar reachability, SOCKS5 health, DNS bridge readiness,
# and HTTPS remote node probes with zero-trap fallback/recovery.

set -f
umask 077
mkdir -p /tmp/flowproxy /var/lock

exec 9>/var/lock/flowproxy-guard.lock
flock -n 9 || exit 0

. /lib/functions.sh
. /usr/share/flowproxy/common.sh
. /usr/share/flowproxy/guard-lib.sh

MY_GEN="${1:-}"
FP_PAUSE_FILE="$PAUSE_REASON_FILE"
FP_GUARD_LOOP=1
STOP_REQUESTED=0
SLEEP_PID=""
FP_CFG_SIG=""
FP_CONF_IFACE="auto"
FP_IFACE=""
FP_NODE_PROBE_URLS=""

cleanup_guard() {
	local cur_pid=""
	IFS= read -r cur_pid < "$WD_PID_FILE" 2>/dev/null || cur_pid=""
	[ "$cur_pid" = "$$" ] && rm -f "$WD_PID_FILE"
}

handle_signal() {
	STOP_REQUESTED=1
	[ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" 2>/dev/null || true
}

trap 'handle_signal' TERM INT
trap 'cleanup_guard' EXIT

echo "$$" > "$WD_PID_FILE"

clamp_number() {
	local _var="$1" _val="$2" _def="$3" _min="$4" _max="$5"
	case "$_val" in ''|*[!0-9]*) _val="$_def" ;; esac
	[ "$_val" -ge "$_min" ] && [ "$_val" -le "$_max" ] || _val="$_def"
	eval "$_var=\$_val"
}

get_monotonic_sec() {
	local _var="$1" _up=""
	IFS=. read -r _up _ < /proc/uptime 2>/dev/null || _up=""
	case "$_up" in
		''|*[!0-9]*) _up=$(date +%s) ;;
	esac
	eval "$_var=\$_up"
}

load_guard_config() {
	local _v _s6 _dom _ab _suf _kw
	set +f
	config_clear 2>/dev/null || true
	config_load flowproxy
	set -f

	config_get FP_ENABLED global enabled "0"
	config_get FP_DEVICE_FALLBACK global device_fallback_enabled "1"
	config_get FP_NODE_FALLBACK global node_fallback_enabled "0"
	config_get FP_PROBE_MODE global device_probe_mode "arp"
	config_get FP_IPV6_MODE global ipv6_mode "bypass"
	config_get FP_SERVER global proxy_server_ip_addr ""
	config_get _s6 global proxy_server_ipv6_addr ""
	_s6="${_s6#\[}"
	_s6="${_s6%\]}"
	FP_SERVER6="${_s6%%%*}"
	config_get FP_CONF_IFACE global interface "auto"
	config_get FP_NODE_PROBE_URLS global node_probe_url ""

	config_get _v global health_socks_port "7890"
	clamp_number FP_SOCKS_PORT "$_v" 7890 1 65535
	config_get _v global health_timeout "5"
	clamp_number FP_TIMEOUT "$_v" 5 1 30
	config_get _v global health_interval "5"
	clamp_number FP_INTERVAL "$_v" 5 2 300
	config_get _v global health_failures "3"
	clamp_number FP_FAILURES "$_v" 3 1 20
	config_get _v global health_successes "2"
	clamp_number FP_SUCCESSES "$_v" 2 1 20

	config_get _dom global domain_direct_enabled "0"
	config_get _ab global adblock_enabled "0"
	config_get _suf global direct_domain_suffix ""
	config_get _kw global direct_domain_keyword ""
	FP_DNS_BRIDGE_ACTIVE=0
	if [ "$_ab" = "1" ] || [ "$FP_IPV6_MODE" = "aaaa_filter" ] || \
	   { [ "$_dom" = "1" ] && [ -n "${_suf}${_kw}" ]; }; then
		FP_DNS_BRIDGE_ACTIVE=1
	fi

	if [ "$FP_PROBE_MODE" != "socks5" ] || [ "$FP_IPV6_MODE" = "divert" ]; then
		FP_IFACE=$(resolve_proxy_iface "$FP_CONF_IFACE" "$FP_SERVER")
	else
		FP_IFACE=""
	fi
}

refresh_guard_config_if_changed() {
	local cur_sig
	cur_sig=$(ls -li --full-time /etc/config/flowproxy /tmp/.uci/flowproxy 2>/dev/null || true)
	if [ -z "$FP_CFG_SIG" ] || [ "$cur_sig" != "$FP_CFG_SIG" ]; then
		load_guard_config
		FP_CFG_SIG="$cur_sig"
	fi
}

is_guard_context_valid() {
	[ "$STOP_REQUESTED" -eq 0 ] || return 1
	[ -f "$STATE_FILE" ] || return 1
	if [ -n "$MY_GEN" ]; then
		local cur_gen=""
		IFS= read -r cur_gen < "$GEN_FILE" 2>/dev/null || cur_gen=""
		[ "$cur_gen" = "$MY_GEN" ] || return 1
	fi
	refresh_guard_config_if_changed
	[ "${FP_ENABLED:-0}" = "1" ] || return 1
	return 0
}

fp_service_running() {
	[ -f "$STATE_FILE" ]
}

fp_probe_device() {
	[ -n "$FP_SERVER" ] || return 1

	if [ "$FP_PROBE_MODE" = "socks5" ]; then
		_run_probe_cmd /usr/sbin/flowproxy-health "$FP_SERVER" "$FP_SOCKS_PORT" "$FP_TIMEOUT" || return 1
	else
		[ -n "$FP_IFACE" ] || FP_IFACE=$(resolve_proxy_iface "$FP_CONF_IFACE" "$FP_SERVER")
		if ! check_proxy_alive "$FP_SERVER" "$FP_IFACE"; then
			if [ "$FP_CONF_IFACE" = "auto" ]; then
				local new_iface
				new_iface=$(resolve_proxy_iface "$FP_CONF_IFACE" "$FP_SERVER")
				if [ -n "$new_iface" ] && [ "$new_iface" != "$FP_IFACE" ]; then
					FP_IFACE="$new_iface"
					check_proxy_alive "$FP_SERVER" "$FP_IFACE" || return 1
				else
					return 1
				fi
			else
				return 1
			fi
		fi
	fi

	if [ "$FP_IPV6_MODE" = "divert" ] && [ -n "$FP_SERVER6" ]; then
		[ -n "$FP_IFACE" ] || FP_IFACE=$(resolve_proxy_iface "$FP_CONF_IFACE" "$FP_SERVER")
		check_proxy_alive_v6 "$FP_SERVER6" "$FP_IFACE" || return 1
	fi

	# Verify local DNS bridge PID when active (not paused/degraded)
	if [ ! -f "$FP_PAUSE_FILE" ] && [ ! -f "$DEGRADED_FILE" ]; then
		if [ "${FP_DNS_BRIDGE_ACTIVE:-0}" = "1" ]; then
			local pid=""
			IFS= read -r pid < /tmp/flowproxy/dns.ready 2>/dev/null || pid=""
			case "$pid" in ''|*[!0-9]*) return 1 ;; esac
			kill -0 "$pid" 2>/dev/null || return 1
		fi
	fi
	return 0
}

fp_probe_node() {
	_run_probe_cmd /usr/sbin/flowproxy-health "$FP_SERVER" "$FP_SOCKS_PORT" "$FP_TIMEOUT" || return 1

	local urls="$FP_NODE_PROBE_URLS" url code
	[ -n "$urls" ] || urls="https://www.youtube.com/generate_204"
	for url in $urls; do
		[ "$STOP_REQUESTED" -eq 0 ] || return 1
		case "$url" in https://*) ;; *) continue ;; esac
		code=$(curl --noproxy '' --socks5-hostname "$FP_SERVER:$FP_SOCKS_PORT" \
			--proto '=https' --proto-redir '=https' --location --max-redirs 2 \
			--connect-timeout "$FP_TIMEOUT" --max-time "$FP_TIMEOUT" \
			--max-filesize 65536 --silent --output /dev/null --write-out '%{http_code}' "$url") || continue
		case "$code" in 2[0-9][0-9]) return 0 ;; esac
	done
	return 1
}

fp_guard_status() {
	local paused=0
	if [ -f "$FP_PAUSE_FILE" ] || [ -f "$DEGRADED_FILE" ]; then
		paused=1
	fi
	write_health_status "$1" "$paused" "$fp_bad" "$fp_good"
}

fp_guard_pause() {
	local reason="$1"
	if acquire_lock 5; then
		if ! is_guard_context_valid; then
			release_lock
			return 1
		fi
		do_degrade "$reason"
		logger -t flowproxy-guard "$reason health check failed repeatedly; restored direct routing and original DNS"
		release_lock
		return 0
	fi
	log_msg warn "Watchdog: lock busy while attempting hot-degrade ($reason); retrying next cycle"
	return 1
}

fp_guard_resume() {
	if acquire_lock 5; then
		if ! is_guard_context_valid; then
			release_lock
			return 1
		fi
		if do_recover; then
			logger -t flowproxy-guard "Health checks recovered; restored FlowProxy diversion"
			release_lock
			return 0
		fi
		log_msg warn "Watchdog: recovery failed; retaining direct fallback"
		release_lock
		return 1
	fi
	log_msg warn "Watchdog: lock busy while attempting recovery; retrying next cycle"
	return 1
}

fp_heal_if_missing() {
	if ! nft -t list table inet flowproxy >/dev/null 2>&1; then
		if acquire_lock 0; then
			if is_guard_context_valid && [ ! -f "$DEGRADED_FILE" ] && ! nft -t list table inet flowproxy >/dev/null 2>&1; then
				log_msg warn "Watchdog: nftables table missing while online; restoring rules and route..."
				restore_nft_rules && add_route || log_msg error "Watchdog: self-heal failed"
			fi
			release_lock
		fi
	fi
}

interruptible_sleep() {
	local secs="$1"
	[ "$STOP_REQUESTED" -eq 1 ] && return 1
	sleep "$secs" &
	SLEEP_PID=$!
	wait "$SLEEP_PID" 2>/dev/null
	SLEEP_PID=""
	[ "$STOP_REQUESTED" -eq 1 ] && return 1
	return 0
}

log_msg info "Watchdog started (gen=${MY_GEN:-manual})"

while is_guard_context_valid; do
	[ "$FP_ENABLED" = "1" ] || break
	[ "${FP_DEVICE_FALLBACK}${FP_NODE_FALLBACK}" != "00" ] || break

	get_monotonic_sec probe_start

	if flock -n "$LOCK_FILE" true 2>/dev/null &&
	   flock -n /var/lock/flowproxy-import.lock true 2>/dev/null; then
		fp_guard_step
	else
		fp_bad=0; fp_good=0; fp_last_failure=''
	fi

	get_monotonic_sec probe_end
	elapsed=$((probe_end - probe_start))
	[ "$elapsed" -lt 0 ] && elapsed=0
	sleep_secs=$((FP_INTERVAL - elapsed))
	[ "$sleep_secs" -lt 1 ] && sleep_secs=1
	interruptible_sleep "$sleep_secs" || break
done

log_msg info "Watchdog stopped"
exit 0
