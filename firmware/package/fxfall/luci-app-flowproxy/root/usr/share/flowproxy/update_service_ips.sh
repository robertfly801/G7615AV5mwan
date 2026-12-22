#!/bin/sh
# FlowProxy v2.0 Unified Updater:
# - Apple & Microsoft 365 service IPv4/IPv6 sets (with custom URL & github_proxy support)
# - File-backed IPv4/IPv6/MAC/Port nftables sets (chnroute, chnroute6, custom sets)
# - Multi-source AdBlock list downloader -> C11 WB-cached shared-memory compiler + SIGHUP reload
# - Non-blocking --async task runner eliminating rpcd R9 synchronous curl stalls

set -eu
umask 022

. /usr/share/flowproxy/common.sh
. /usr/share/flowproxy/service_ips.sh

SERVICE_CACHE="/etc/flowproxy/service-ips"
LIST_STATUS_DIR="/etc/flowproxy/list-status"
ADBLOCK_STATUS_FILE="/etc/flowproxy/adblock_status.json"
ADBLOCK_SRC_CACHE="/tmp/flowproxy/adblock-src"
TASK_STATUS_FILE="/tmp/flowproxy/update-task.json"
RUNTIME="/tmp/flowproxy/ip-updater"

DEFAULT_APPLE_URL="https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Apple/Apple.list"

json_escape() {
	printf '%s' "${1:-}" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n\r' '  '
}

write_task_state() {
	local phase="$1" target="$2" ok="$3" count="${4:-0}" msg="${5:-}"
	mkdir -p /tmp/flowproxy
	printf '{"phase":"%s","target":"%s","result":%s,"count":%s,"message":"%s","updated_at":%s}\n' \
		"$phase" "$(json_escape "$target")" "$ok" "${count:-0}" "$(json_escape "$msg")" "$(date +%s)" \
		> "${TASK_STATUS_FILE}.next.$$"
	mv -f "${TASK_STATUS_FILE}.next.$$" "$TASK_STATUS_FILE"
}

service_enabled() {
	[ "$(uci -q get "flowproxy.global.${1}_ip_direct_enabled" || true)" = "1" ]
}

write_service_status() {
	local vendor="$1" result="$2" count="${3:-0}" count6="${4:-0}" previous=0
	mkdir -p "$SERVICE_CACHE"
	if [ -s "$SERVICE_CACHE/$vendor.json" ]; then
		previous=$(jsonfilter -i "$SERVICE_CACHE/$vendor.json" -e '@.last_success' 2>/dev/null || echo 0)
	fi
	[ "$result" != "ok" ] || previous=$(date +%s)
	printf '{"last_success":%s,"last_attempt":%s,"count":%s,"count6":%s,"result":"%s"}\n' \
		"${previous:-0}" "$(date +%s)" "${count:-0}" "${count6:-0}" "$result" > "$SERVICE_CACHE/$vendor.json.next"
	mv -f "$SERVICE_CACHE/$vendor.json.next" "$SERVICE_CACHE/$vendor.json"
}

file_mtime_epoch() {
	local path="$1"
	[ -f "$path" ] || { echo 0; return; }
	local ts=""
	ts=$(date -r "$path" +%s 2>/dev/null || stat -c %Y "$path" 2>/dev/null || echo 0)
	case "$ts" in ''|*[!0-9]*) ts=0 ;; esac
	echo "$ts"
}

write_list_status() {
	local section="$1" result="$2" count="${3:-0}" file_path="${4:-}"
	mkdir -p "$LIST_STATUS_DIR"
	local status_file="$LIST_STATUS_DIR/$section.json"
	local previous=0
	if [ -s "$status_file" ]; then
		previous=$(jsonfilter -i "$status_file" -e '@.last_success' 2>/dev/null || echo 0)
	fi
	if [ "${previous:-0}" -eq 0 ] && [ -n "$file_path" ] && [ -f "$file_path" ]; then
		previous=$(file_mtime_epoch "$file_path")
	fi
	if [ "$result" = "ok" ]; then
		previous=$(date +%s)
	elif [ "${count:-0}" -eq 0 ] && [ -n "$file_path" ] && [ -f "$file_path" ]; then
		count=$(wc -l < "$file_path" 2>/dev/null | tr -d ' ' || echo 0)
	fi
	printf '{"last_success":%s,"last_attempt":%s,"count":%s,"result":"%s"}\n' \
		"${previous:-0}" "$(date +%s)" "${count:-0}" "$result" > "${status_file}.next"
	mv -f "${status_file}.next" "$status_file"
}

_FP_CURL_HTTP=""
curl_supports_http() {
	if [ -z "$_FP_CURL_HTTP" ]; then
		if command -v curl >/dev/null 2>&1 &&
		   curl -V 2>/dev/null | grep -qiE '^Protocols:.*( |^)https( |$)'; then
			_FP_CURL_HTTP=1
		else
			_FP_CURL_HTTP=0
		fi
	fi
	[ "$_FP_CURL_HTTP" = "1" ]
}

download_url_to() {
	local raw_url="$1" out="$2" max_bytes="${3:-8388608}"
	local url attempt=0
	url=$(apply_github_proxy "$raw_url")
	# S-13: https only (see generate_nft.sh).
	case "$url" in
		https://*) ;;
		*) return 1 ;;
	esac
	while [ "$attempt" -lt 2 ]; do
		attempt=$((attempt + 1))
		rm -f "$out"
		if curl_supports_http; then
			if curl --noproxy '*' --proto '=https' --proto-redir '=https' --location --max-redirs 4 \
				--fail --silent --show-error --connect-timeout 10 --max-time 50 \
				--max-filesize "$max_bytes" "$url" -o "$out"; then
				return 0
			fi
		elif command -v uclient-fetch >/dev/null 2>&1; then
			if uclient-fetch -q -T 30 -O "$out" "$url"; then
				local sz
				sz=$(wc -c < "$out" 2>/dev/null | tr -d ' ')
				if [ -n "$sz" ] && [ "$sz" -le "$max_bytes" ]; then
					return 0
				fi
				rm -f "$out"
				return 1
			fi
		else
			if wget -q -O "$out" "$url" --timeout=30; then
				local sz
				sz=$(wc -c < "$out" 2>/dev/null | tr -d ' ')
				if [ -n "$sz" ] && [ "$sz" -le "$max_bytes" ]; then
					return 0
				fi
				rm -f "$out"
				return 1
			fi
		fi
		[ "$attempt" -lt 2 ] && sleep 2
	done
	rm -f "$out"
	return 1
}

# Universal extractor for service vendor feeds: supports Clash .list (IP-CIDR / IP-CIDR6),
# Microsoft Office JSON ([{"ips":[...]}]), and plain IPv4/IPv6 CIDR lines.
extract_mixed_cidrs() {
	local in_file="$1" out_v4="$2" out_v6="$3"
	if head -c 64 "$in_file" 2>/dev/null | grep -q '\[' && command -v jsonfilter >/dev/null 2>&1; then
		jsonfilter -i "$in_file" -e '@[*].ips[*]' > "${in_file}.ips" 2>/dev/null || : > "${in_file}.ips"
	else
		tr -d '\r' < "$in_file" | awk -F, '
			/^[[:space:]]*(#|;|\/\/|$)/ { next }
			$1 == "IP-CIDR" || $1 == "IP-CIDR6" { print $2; next }
			NF == 1 { sub(/#.*/, "", $1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1); if ($1 != "") print $1 }
		' > "${in_file}.ips"
	fi

	awk 'index($0, ":") == 0 { if (index($0, "/") == 0) print $0 "/32"; else print }' "${in_file}.ips" >> "$out_v4"
	awk 'index($0, ":") > 0  { if (index($0, "/") == 0) print $0 "/128"; else print }' "${in_file}.ips" >> "$out_v6"
}

fetch_service_vendor() {
	local vendor="$1" work="$2"
	local custom_url=""
	: > "$work/input4"
	: > "$work/input6"

	case "$vendor" in
		apple)
			custom_url=$(uci -q get flowproxy.global.apple_ip_url || true)
			local eff_url="${custom_url:-$DEFAULT_APPLE_URL}"
			download_url_to "$eff_url" "$work/raw" 4194304 || return 1
			extract_mixed_cidrs "$work/raw" "$work/input4" "$work/input6"
			# Enforce canonical 17.0.0.0/8 check when using default upstream feed
			if [ -z "$custom_url" ]; then
				grep -qx '17.0.0.0/8' "$work/input4" || return 1
			fi
			;;
		microsoft)
			custom_url=$(uci -q get flowproxy.global.microsoft_ip_url || true)
			if [ -n "$custom_url" ]; then
				download_url_to "$custom_url" "$work/raw" 4194304 || return 1
				extract_mixed_cidrs "$work/raw" "$work/input4" "$work/input6"
			else
				local id instance
				id=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo "00000000-0000-4000-8000-000000000001")
				for instance in worldwide China; do
					download_url_to "https://endpoints.office.com/endpoints/$instance?clientrequestid=$id" \
						"$work/$instance.json" 4194304 || return 1
					extract_mixed_cidrs "$work/$instance.json" "$work/input4" "$work/input6"
				done
			fi
			;;
		*)
			return 1
			;;
	esac

	fp_service_validate "$work/input4" v4 > "$work/next.cidr" || return 1
	if [ -s "$work/input6" ]; then
		fp_service_validate "$work/input6" v6 > "$work/next6.cidr" 2>/dev/null || : > "$work/next6.cidr"
	else
		: > "$work/next6.cidr"
	fi

	awk '
		BEGIN { print "table inet fp_service_validate {\n\tset addresses {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = {" }
		NF { printf "%s%s", n++ ? ", " : "\t\t\t", $0 }
		END { print "\n\t\t}\n\t}\n}" }
	' "$work/next.cidr" > "$work/check.nft"
	nft -c -f "$work/check.nft" >/dev/null 2>&1 || return 1
}

publish_service_vendor() {
	local vendor="$1" work="$2"
	local set4="fp_${1}_service_v4"
	local set6="fp_${1}_service_v6"
	mkdir -p "$SERVICE_CACHE"
	if ! acquire_lock 15; then
		return 1
	fi
	local rc=0
	if service_enabled "$vendor" && [ -f "$STATE_FILE" ] && [ ! -f "$DEGRADED_FILE" ]; then
		if [ -s "$work/next.cidr" ] && nft list set inet flowproxy "$set4" >/dev/null 2>&1; then
			{
				printf 'flush set inet flowproxy %s\nadd element inet flowproxy %s { ' "$set4" "$set4"
				awk 'NF { printf "%s%s", n++ ? ", " : "", $0 }' "$work/next.cidr"
				printf ' }\n'
			} > "$work/apply4.nft"
			if ! nft -c -f "$work/apply4.nft" >/dev/null 2>&1 || ! nft -f "$work/apply4.nft" >/dev/null 2>&1; then
				rc=1
			fi
		fi
		if [ "$rc" -eq 0 ] && [ -s "$work/next6.cidr" ] && nft list set inet flowproxy "$set6" >/dev/null 2>&1; then
			{
				printf 'flush set inet flowproxy %s\nadd element inet flowproxy %s { ' "$set6" "$set6"
				awk 'NF { printf "%s%s", n++ ? ", " : "", $0 }' "$work/next6.cidr"
				printf ' }\n'
			} > "$work/apply6.nft"
			nft -c -f "$work/apply6.nft" >/dev/null 2>&1 && nft -f "$work/apply6.nft" >/dev/null 2>&1 || true
		fi
	fi
	if [ "$rc" -eq 0 ]; then
		if ! cmp -s "$work/next.cidr" "$SERVICE_CACHE/$vendor.cidr" 2>/dev/null; then
			cp "$work/next.cidr" "$SERVICE_CACHE/$vendor.cidr.next"
			chmod 0644 "$SERVICE_CACHE/$vendor.cidr.next"
			mv -f "$SERVICE_CACHE/$vendor.cidr.next" "$SERVICE_CACHE/$vendor.cidr"
		fi
		if [ -s "$work/next6.cidr" ] && ! cmp -s "$work/next6.cidr" "$SERVICE_CACHE/${vendor}6.cidr" 2>/dev/null; then
			cp "$work/next6.cidr" "$SERVICE_CACHE/${vendor}6.cidr.next"
			chmod 0644 "$SERVICE_CACHE/${vendor}6.cidr.next"
			mv -f "$SERVICE_CACHE/${vendor}6.cidr.next" "$SERVICE_CACHE/${vendor}6.cidr"
		fi
		[ ! -f "$NFT_CONF" ] || generate_nft_cache "$NFT_CONF" >/dev/null 2>&1 || true
	fi
	release_lock
	return "$rc"
}

validate_and_prepare_nftset_file() {
	local raw_file="$1" set_type="$2" min_entries="$3" out_file="$4" check_nft="$5"
	[ -s "$raw_file" ] || return 1

	fp_sanitize_elements "$set_type" "$raw_file" > "$out_file" || return 1

	local line_cnt
	line_cnt=$(wc -l < "$out_file" | tr -d ' ')
	if [ "${line_cnt:-0}" -lt "$min_entries" ]; then
		return 1
	fi

	local flags_block=""
	case "$set_type" in
		ipv4_addr|ipv6_addr|inet_service)
			flags_block=$(printf '\t\tflags interval\n\t\tauto-merge\n')
			;;
		ether_addr)
			if grep -q '-' "$out_file"; then
				flags_block=$(printf '\t\tflags interval\n')
			fi
			;;
	esac

	{
		printf 'table inet fp_list_validate {\n\tset entries {\n\t\ttype %s\n' "$set_type"
		[ -z "$flags_block" ] || printf '%s\n' "$flags_block"
		printf '\t\telements = {\n'
		awk 'NF { printf "%s%s", n++ ? ", " : "\t\t\t", $0; if (n % 8 == 0) printf "\n\t\t\t" }' "$out_file"
		printf '\n\t\t}\n\t}\n}\n'
	} > "$check_nft"

	nft -c -f "$check_nft" >/dev/null 2>&1 || return 1
	return 0
}

publish_nftset_file() {
	local section="$1" target_path="$3" work="$4"
	mkdir -p "$(dirname "$target_path")"

	local staged_file="${target_path}.tmp.$$"
	cp "$work/next.list" "$staged_file" || { rm -f "$staged_file"; return 1; }
	chmod 0644 "$staged_file" 2>/dev/null || true
	mv -f "$staged_file" "$target_path" || { rm -f "$staged_file"; return 1; }

	if ! acquire_lock 15; then
		log_msg warn "List $section updated on disk ($target_path), lock busy; will sync on next reload"
		return 0
	fi

	local rc=0
	local sec_enabled
	sec_enabled=$(uci -q get "flowproxy.$section.enabled" || true); sec_enabled="${sec_enabled:-1}"

	if [ "$sec_enabled" != "0" ] && [ -f "$STATE_FILE" ] && [ ! -f "$DEGRADED_FILE" ] &&
	   nft list set inet flowproxy "$section" >/dev/null 2>&1; then
		local merged_elems="" e
		if [ "$section" = "private_dst_ip_v4" ]; then
			local auto_gen
			auto_gen=$(uci -q get "flowproxy.$section.auto_generate" || true)
			if [ "$auto_gen" = "1" ] || [ -z "$auto_gen" ]; then
				merged_elems="0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
			fi
		fi
		for e in $(uci -q get "flowproxy.$section.elements" || true); do
			[ -n "$merged_elems" ] && merged_elems="${merged_elems}, "
			merged_elems="${merged_elems}${e}"
		done

		{
			printf 'flush set inet flowproxy %s\nadd element inet flowproxy %s { ' "$section" "$section"
			[ -z "$merged_elems" ] || printf '%s, ' "$merged_elems"
			awk 'NF { printf "%s%s", n++ ? ", " : "", $0 }' "$work/next.list"
			printf ' }\n'
		} > "$work/apply.nft"

		if ! nft -c -f "$work/apply.nft" >/dev/null 2>&1 || ! nft -f "$work/apply.nft" >/dev/null 2>&1; then
			log_msg warn "Hot reload of set @$section failed; attempting full atomic table refresh..."
			apply_nft_rules || rc=1
		fi
	fi

	if [ "$rc" -eq 0 ] && [ -f "$NFT_CONF" ]; then
		generate_nft_cache "$NFT_CONF" >/dev/null 2>&1 || true
	fi

	release_lock
	return "$rc"
}

update_single_nftset() {
	local section="$1"
	local mode="${2:-force}"
	local override_url="${3:-}"
	local override_path="${4:-}"

	local sec_type enabled auto_upd interval url file_path
	sec_type=$(uci -q get "flowproxy.$section.type" || true); sec_type="${sec_type:-ipv4_addr}"
	enabled=$(uci -q get "flowproxy.$section.enabled" || true); enabled="${enabled:-1}"
	auto_upd=$(uci -q get "flowproxy.$section.auto_update" || true)
	case "$section" in chnroute_dst_ip_v4|chnroute_dst_ip_v6) auto_upd="${auto_upd:-1}" ;; esac
	interval=$(uci -q get "flowproxy.$section.update_interval" || true); interval="${interval:-168}"
	case "$interval" in ''|*[!0-9]*) interval=168 ;; esac
	[ "$interval" -lt 1 ] && interval=1
	[ "$interval" -gt 8760 ] && interval=8760

	url="${override_url:-$(uci -q get "flowproxy.$section.download_url" || true)}"
	file_path="${override_path:-$(uci -q get "flowproxy.$section.file_path" || true)}"
	[ "$section" = "chnroute_dst_ip_v4" ] && [ -z "$file_path" ] && file_path="/usr/share/flowproxy/chnroute.txt"
	[ "$section" = "chnroute_dst_ip_v6" ] && [ -z "$file_path" ] && file_path="/etc/flowproxy/chnroute6.txt"

	[ -n "$url" ] && [ -n "$file_path" ] || return 1

	if [ "$mode" = "due" ]; then
		[ "$enabled" != "0" ] && [ "$auto_upd" = "1" ] || return 0
		if [ "$sec_type" = "ipv6_addr" ] && [ "$(uci -q get flowproxy.global.ipv6_mode || echo bypass)" != "divert" ]; then
			return 0
		fi
		local now last_ts status_file="$LIST_STATUS_DIR/$section.json"
		now=$(date +%s)
		last_ts=0
		if [ -s "$status_file" ]; then
			last_ts=$(jsonfilter -i "$status_file" -e '@.last_success' 2>/dev/null || echo 0)
		fi
		if [ "${last_ts:-0}" -eq 0 ] && [ -f "$file_path" ]; then
			last_ts=$(file_mtime_epoch "$file_path")
		fi
		if [ "$((now - ${last_ts:-0}))" -lt "$((interval * 3600))" ]; then
			return 0
		fi
	fi

	local min_entries=1
	[ "$section" = "chnroute_dst_ip_v4" ] && min_entries=500
	[ "$section" = "chnroute_dst_ip_v6" ] && min_entries=100

	mkdir -p "$RUNTIME"
	local work
	work=$(mktemp -d "$RUNTIME/${section}.XXXXXX")

	if download_url_to "$url" "$work/raw" 8388608 &&
	   validate_and_prepare_nftset_file "$work/raw" "$sec_type" "$min_entries" "$work/next.list" "$work/check.nft" &&
	   publish_nftset_file "$section" "$sec_type" "$file_path" "$work"; then
		local count
		count=$(wc -l < "$work/next.list" | tr -d ' ')
		write_list_status "$section" "ok" "$count" "$file_path"
		log_msg info "IP list @$section updated and reloaded atomically ($count entries)"
		logger -t flowproxy-updater "$section list verified and reloaded ($count entries)"
		LAST_UPDATED_COUNT="$count"
		rm -rf "$work"
		return 0
	fi

	write_list_status "$section" "failed" 0 "$file_path"
	log_msg warn "IP list @$section update failed from $url; keeping existing file $file_path"
	logger -t flowproxy-updater "$section update failed; keeping existing list"
	rm -rf "$work"
	return 1
}

run_service_ips_pass() {
	local mode="${1:-force}"
	local vendor work failed=0 last now
	mkdir -p "$SERVICE_CACHE" "$RUNTIME"
	local total_cnt=0
	for vendor in apple microsoft; do
		if [ "$mode" = "due" ]; then
			service_enabled "$vendor" || continue
		else
			# Manual force updates enabled vendors (or both if neither toggled yet)
			if ! service_enabled apple && ! service_enabled microsoft; then
				:
			else
				service_enabled "$vendor" || continue
			fi
		fi
		now=$(date +%s)
		if [ "$mode" = "due" ] && [ -s "$SERVICE_CACHE/$vendor.json" ]; then
			last=$(jsonfilter -i "$SERVICE_CACHE/$vendor.json" -e '@.last_success' 2>/dev/null || echo 0)
			[ "$((now - ${last:-0}))" -ge 86400 ] || continue
		fi
		work=$(mktemp -d "$RUNTIME/$vendor.XXXXXX")
		if fetch_service_vendor "$vendor" "$work" && publish_service_vendor "$vendor" "$work"; then
			local c4 c6
			c4=$(wc -l < "$work/next.cidr" | tr -d ' ')
			c6=$(wc -l < "$work/next6.cidr" | tr -d ' ')
			total_cnt=$((total_cnt + c4 + c6))
			write_service_status "$vendor" "ok" "$c4" "$c6"
			log_msg info "Service IP list ($vendor) verified and reloaded (v4=$c4, v6=$c6)"
			logger -t flowproxy-updater "$vendor IP list verified and applied (v4=$c4, v6=$c6)"
		else
			write_service_status "$vendor" "failed"
			log_msg warn "Service IP list ($vendor) update failed; keeping last valid list"
			logger -t flowproxy-updater "$vendor update failed; keeping last valid list"
			failed=1
		fi
		rm -rf "$work"
	done
	LAST_UPDATED_COUNT="$total_cnt"
	return "$failed"
}

run_file_sets_pass() {
	local mode="${1:-due}"
	local sections s failed=0
	sections=$(uci -q show flowproxy | sed -n 's/^flowproxy\.\([^.=]*\)=nftset$/\1/p')
	for s in $sections; do
		local url path enabled auto_upd
		enabled=$(uci -q get "flowproxy.$s.enabled" || true); enabled="${enabled:-1}"
		[ "$enabled" = "0" ] && continue
		url=$(uci -q get "flowproxy.$s.download_url" || true)
		path=$(uci -q get "flowproxy.$s.file_path" || true)
		[ -n "$url" ] && [ -n "$path" ] || continue
		if [ "$mode" = "due" ]; then
			auto_upd=$(uci -q get "flowproxy.$s.auto_update" || true)
			case "$s" in chnroute_dst_ip_v4|chnroute_dst_ip_v6) auto_upd="${auto_upd:-1}" ;; esac
			[ "$auto_upd" = "1" ] || continue
		fi
		update_single_nftset "$s" "$mode" "" "" || failed=1
	done
	return "$failed"
}

write_adblock_status() {
	local result="$1" rules="${2:-0}" allows="${3:-0}" pruned="${4:-0}" storage="${5:-none}" bytes="${6:-0}"
	mkdir -p /etc/flowproxy
	local prev=0
	if [ -s "$ADBLOCK_STATUS_FILE" ]; then
		prev=$(jsonfilter -i "$ADBLOCK_STATUS_FILE" -e '@.last_success' 2>/dev/null || echo 0)
	fi
	[ "$result" != "ok" ] || prev=$(date +%s)
	printf '{"last_success":%s,"last_attempt":%s,"rules":%s,"allows":%s,"pruned":%s,"storage":"%s","bytes":%s,"result":"%s"}\n' \
		"${prev:-0}" "$(date +%s)" "${rules:-0}" "${allows:-0}" "${pruned:-0}" "$storage" "${bytes:-0}" "$result" \
		> "${ADBLOCK_STATUS_FILE}.next"
	mv -f "${ADBLOCK_STATUS_FILE}.next" "$ADBLOCK_STATUS_FILE"
}

compile_and_notify_adblock() {
	local allow_f="$1" block_f="$2"
	shift 2
	set -- --allow "$allow_f" --block "$block_f" "$@"

	local out_json=""
	if out_json=$("$FP_ENGINE_BIN" adblock-compile "$@" 2>/dev/null); then
		local rules allows pruned storage bytes
		rules=$(printf '%s' "$out_json" | jsonfilter -e '@.rules' 2>/dev/null || echo 0)
		allows=$(printf '%s' "$out_json" | jsonfilter -e '@.allows' 2>/dev/null || echo 0)
		pruned=$(printf '%s' "$out_json" | jsonfilter -e '@.pruned' 2>/dev/null || echo 0)
		storage=$(printf '%s' "$out_json" | jsonfilter -e '@.storage' 2>/dev/null || echo "tmpfs")
		bytes=$(printf '%s' "$out_json" | jsonfilter -e '@.bytes' 2>/dev/null || echo 0)

		write_adblock_sig
		write_adblock_status "ok" "$rules" "$allows" "$pruned" "$storage" "$bytes"
		LAST_UPDATED_COUNT="$rules"

		# Zero-downtime SIGHUP signal to live flowproxy-dns if running
		if [ -s /tmp/flowproxy/dns.ready ]; then
			local dpid
			dpid=$(cat /tmp/flowproxy/dns.ready 2>/dev/null || true)
			case "$dpid" in ''|*[!0-9]*) ;; *) kill -HUP "$dpid" 2>/dev/null || true ;; esac
		fi
		log_msg info "AdBlock compiled into $storage ($rules rules, $allows whitelist, $pruned pruned, $bytes B)"
		return 0
	fi
	return 1
}

recompile_adblock_cached() {
	[ -x "$FP_ENGINE_BIN" ] || return 1
	local urls
	urls=$(uci -q get flowproxy.global.adblock_urls || true)
	if [ -n "$urls" ] && [ ! -s "$ADBLOCK_SRC_CACHE/src_1.txt" ]; then
		run_adblock_pass force
		return $?
	fi

	mkdir -p "$ADBLOCK_SRC_CACHE" "$RUNTIME"
	local work
	work=$(mktemp -d "$RUNTIME/abrecomp.XXXXXX")
	{ uci -q get flowproxy.global.adblock_whitelist || true; } | tr ' ' '\n' > "$work/allow.txt"
	{ uci -q get flowproxy.global.adblock_custom_domains || true; } | tr ' ' '\n' > "$work/block.txt"

	set --
	local f
	for f in "$ADBLOCK_SRC_CACHE"/src_*.txt; do
		[ -s "$f" ] && set -- "$@" "$f"
	done

	local rc=0
	compile_and_notify_adblock "$work/allow.txt" "$work/block.txt" "$@" || rc=1
	rm -rf "$work"
	return "$rc"
}

run_adblock_pass() {
	local mode="${1:-force}"
	[ -x "$FP_ENGINE_BIN" ] || return 1

	local ab_en auto_upd interval cfg_urls
	ab_en=$(uci -q get flowproxy.global.adblock_enabled || true); ab_en="${ab_en:-0}"
	auto_upd=$(uci -q get flowproxy.global.adblock_auto_update || true); auto_upd="${auto_upd:-1}"
	interval=$(uci -q get flowproxy.global.adblock_update_interval || true); interval="${interval:-72}"
	cfg_urls="${FP_OVERRIDE_URLS:-$(uci -q get flowproxy.global.adblock_urls || true)}"
	case "$interval" in ''|*[!0-9]*) interval=72 ;; esac
	[ "$interval" -lt 1 ] && interval=1

	if [ "$mode" = "due" ]; then
		[ "$ab_en" = "1" ] || return 0
		local st_json has_active=0 cache_cold=0
		[ -n "$cfg_urls" ] && [ ! -s "$ADBLOCK_SRC_CACHE/src_1.txt" ] && cache_cold=1
		st_json=$("$FP_ENGINE_BIN" npu-status 2>/dev/null || true)
		case "$st_json" in
			*'"adblock_storage":"tmpfs"'*)
				has_active=1
				;;
		esac
		if [ "$has_active" = "1" ] && [ "$cache_cold" = "0" ]; then
			[ "$auto_upd" = "1" ] || return 0
			local now last_ts=0
			now=$(date +%s)
			if [ -s "$ADBLOCK_STATUS_FILE" ]; then
				last_ts=$(jsonfilter -i "$ADBLOCK_STATUS_FILE" -e '@.last_success' 2>/dev/null || echo 0)
			fi
			if [ "$((now - ${last_ts:-0}))" -lt "$((interval * 3600))" ]; then
				return 0
			fi
		fi
	fi

	mkdir -p "$ADBLOCK_SRC_CACHE" "$RUNTIME"
	local work
	work=$(mktemp -d "$RUNTIME/adblock.XXXXXX")

	local idx=0 ok_sources=0 any_url=0
	for u in $cfg_urls; do
		any_url=1
		idx=$((idx + 1))
		local dl_tmp="$work/dl_${idx}.txt"
		local cache_f="$ADBLOCK_SRC_CACHE/src_${idx}.txt"
		if download_url_to "$u" "$dl_tmp" 8388608 && [ -s "$dl_tmp" ]; then
			mv -f "$dl_tmp" "$cache_f"
			ok_sources=$((ok_sources + 1))
		elif [ -s "$cache_f" ]; then
			log_msg warn "AdBlock source #$idx ($u) download failed; reusing cached copy"
			ok_sources=$((ok_sources + 1))
		else
			rm -f "$dl_tmp"
			log_msg warn "AdBlock source #$idx ($u) download failed with no cached copy"
		fi
	done

	# Trim stale higher-numbered cached files if URL list shrank
	local old_idx=$((idx + 1))
	while [ "$old_idx" -le 32 ]; do
		rm -f "$ADBLOCK_SRC_CACHE/src_${old_idx}.txt"
		old_idx=$((old_idx + 1))
	done

	{ uci -q get flowproxy.global.adblock_whitelist || true; } | tr ' ' '\n' > "$work/allow.txt"
	{ uci -q get flowproxy.global.adblock_custom_domains || true; } | tr ' ' '\n' > "$work/block.txt"

	if [ "$any_url" = "1" ] && [ "$ok_sources" = "0" ]; then
		if [ -s "$RUNTIME/adblock.bin" ] || [ ! -s "$work/block.txt" ]; then
			write_adblock_status "failed"
			rm -rf "$work"
			return 1
		fi
	fi

	set --
	local i=1
	while [ "$i" -le "$idx" ]; do
		[ -s "$ADBLOCK_SRC_CACHE/src_${i}.txt" ] && set -- "$@" "$ADBLOCK_SRC_CACHE/src_${i}.txt"
		i=$((i + 1))
	done

	if compile_and_notify_adblock "$work/allow.txt" "$work/block.txt" "$@"; then
		rm -rf "$work"
		return 0
	fi

	write_adblock_status "failed"
	rm -rf "$work"
	return 1
}

# BusyBox 1.37 flock supports -s/-x/-n/-u/-c (NO -w flag); implement bounded wait loop
with_updater_lock() {
	mkdir -p /var/lock
	exec 9>/var/lock/flowproxy-service-ips.lock
	if [ "${1:-}" = "wait" ]; then
		local waited=0
		while ! flock -n 9 2>/dev/null; do
			if [ "$waited" -ge 45 ]; then
				exec 9>&- 2>/dev/null || true
				return 1
			fi
			waited=$((waited + 1))
			sleep 1
		done
	else
		if ! flock -n 9 2>/dev/null; then
			exec 9>&- 2>/dev/null || true
			return 0
		fi
	fi
	shift
	local rc=0
	"$@" || rc=$?
	flock -u 9 2>/dev/null || true
	exec 9>&- 2>/dev/null || true
	return "$rc"
}

LAST_UPDATED_COUNT=0

case "${1:---once}" in
	--once)
		with_updater_lock nowait run_service_ips_pass force
		;;
	--recompile-adblock)
		with_updater_lock wait recompile_adblock_cached
		;;
	--adblock)
		if with_updater_lock wait run_adblock_pass force; then
			printf '{"result":true,"count":%s,"last_success":%s}\n' "${LAST_UPDATED_COUNT:-0}" "$(date +%s)"
			exit 0
		else
			printf '{"result":false,"error":"AdBlock download or compilation failed; previous table retained"}\n'
			exit 1
		fi
		;;
	--all)
		rc=0
		with_updater_lock nowait run_service_ips_pass force || rc=1
		with_updater_lock nowait run_file_sets_pass force || rc=1
		with_updater_lock nowait run_adblock_pass due || rc=1
		exit "$rc"
		;;
	--chnroute)
		target_sec="${2:-chnroute_dst_ip_v4}"
		if with_updater_lock wait update_single_nftset "$target_sec" force "${FP_OVERRIDE_URL:-}" "${FP_OVERRIDE_PATH:-}"; then
			printf '{"result":true,"count":%s,"last_success":%s}\n' "${LAST_UPDATED_COUNT:-0}" "$(date +%s)"
			exit 0
		else
			printf '{"result":false,"error":"Download or validation failed; existing list preserved"}\n'
			exit 1
		fi
		;;
	--async)
		target="${2:-chnroute_dst_ip_v4}"
		write_task_state "running" "$target" "null" 0 "Downloading and validating rules..."
		rc=0
		case "$target" in
			service_ips)
				with_updater_lock wait run_service_ips_pass force || rc=1
				;;
			adblock)
				with_updater_lock wait run_adblock_pass force || rc=1
				;;
			*)
				with_updater_lock wait update_single_nftset "$target" force "${FP_OVERRIDE_URL:-}" "${FP_OVERRIDE_PATH:-}" || rc=1
				;;
		esac
		if [ "$rc" -eq 0 ]; then
			write_task_state "done" "$target" "true" "${LAST_UPDATED_COUNT:-0}" "Updated successfully"
			exit 0
		else
			write_task_state "done" "$target" "false" 0 "Download or validation failed; existing rules preserved"
			exit 1
		fi
		;;
	--watch)
		trap 'exit 0' TERM INT
		sleep 12 & wait $! || exit 0
		while :; do
			had_err=0
			with_updater_lock nowait run_adblock_pass due || had_err=1
			with_updater_lock nowait run_service_ips_pass due || had_err=1
			with_updater_lock nowait run_file_sets_pass due || had_err=1
			if [ "$had_err" -eq 1 ]; then
				sleep 300 & wait $! || break
			else
				sleep 3600 & wait $! || break
			fi
		done
		;;
	*)
		echo "usage: update_service_ips.sh [--once|--adblock|--all|--chnroute [section]|--async <target>|--watch]" >&2
		exit 2
		;;
esac
