#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Shared LAN-management invariant helpers (audit N-01/N-05).
# Single source for "which ports belong in br-lan": board.json lan
# ports minus ports already claimed as another ENABLED interface's
# device (e.g. lan1 reassigned as wan2 must never be pulled back into
# br-lan). A disabled / auto=0 interface claims nothing: the default
# wan2 skeleton (audit N-06) sits disabled on lan1 while lan1 is still
# a LAN port, and repair must keep it in br-lan until wan2 is enabled.

zte_lan_bridge_ports() {
	local ports claimed p out=""
	ports="$(jsonfilter -i /etc/board.json -e '@.network.lan.ports[*]' 2>/dev/null)"
	[ -n "$ports" ] || ports="lan2 lan3 lan4"
	claimed=" "
	local s dev
	for s in $(uci -q show network 2>/dev/null | sed -n 's/^network\.\([^.=]*\)=interface$/\1/p'); do
		[ "$(uci -q get "network.$s.disabled")" = "1" ] && continue
		[ "$(uci -q get "network.$s.auto")" = "0" ] && continue
		dev="$(uci -q get "network.$s.device")"
		[ -n "$dev" ] && claimed="$claimed$dev "
	done
	for p in $ports; do
		[ "$p" = "br-lan" ] && continue
		case "$claimed" in
			*" $p "*) ;;
			*) out="$out $p" ;;
		esac
	done
	echo "${out# }"
}

# Echo section id of device named br-lan, or empty.
zte_br_lan_section() {
	local sec
	for sec in $(uci -q show network 2>/dev/null | sed -n 's/^network\.\([^.=]*\)=device$/\1/p'); do
		if [ "$(uci -q get "network.$sec.name")" = "br-lan" ]; then
			echo "$sec"; return 0
		fi
	done
	return 1
}

# Ensure br-lan device exists, enabled, with non-empty ports.
# Echoes a repair reason on stdout when it changed something.
zte_ensure_br_lan() {
	local sec ports
	sec="$(zte_br_lan_section)"
	if [ -z "$sec" ]; then
		sec="$(uci -q add network device)"
		[ -n "$sec" ] || return 1
		uci -q set "network.$sec.name=br-lan"
		uci -q set "network.$sec.type=bridge"
		for ports in $(zte_lan_bridge_ports); do
			uci -q add_list "network.$sec.ports=$ports"
		done
		echo "br-lan device recreated"
		return 0
	fi
	if [ "$(uci -q get "network.$sec.disabled")" = "1" ]; then
		uci -q delete "network.$sec.disabled"
		echo "br-lan disabled flag cleared"
	fi
	if [ -z "$(uci -q get "network.$sec.ports")" ]; then
		for ports in $(zte_lan_bridge_ports); do
			uci -q add_list "network.$sec.ports=$ports"
		done
		echo "br-lan ports restored"
	fi
	return 0
}
