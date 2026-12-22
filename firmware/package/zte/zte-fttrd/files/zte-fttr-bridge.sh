#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Audit F3-01/N-07: single source for fttr0 bridge membership.
#
# Desired state is derived from exactly one predicate:
#   zte_fttr.global.enabled = 1  AND  zte_fttr.global.auto_bridge != 0
# (auto_bridge defaults to 1 when unset, matching zte_fttr.config).
# Every caller (uci-defaults 96_zte-fttr-bridge on sysupgrade, the
# zte-fttrd init script on start/reload, LuCI save) reconciles towards
# that predicate in BOTH directions: fttr0 is added when desired and
# removed when not. The old uci-defaults only ever added, so turning
# FTTR off left fttr0 in br-lan and keep-config sysupgrade re-added it.
#
# Sourced, not executed. Sets ZTE_FTTR_BRIDGE_CHANGED=1 when it changed
# the network config (already committed); callers that run after netifd
# is up must then reload the network for the change to take effect.

zte_fttr_bridge_desired() {
	[ "$(uci -q get zte_fttr.global.enabled)" = "1" ] || return 1
	[ "$(uci -q get zte_fttr.global.auto_bridge)" = "0" ] && return 1
	return 0
}

zte_fttr_bridge_sync() {
	local sec ports p has
	ZTE_FTTR_BRIDGE_CHANGED=0

	# No FTTR companion hardware: nothing to reconcile. (Boards without
	# the DT node never have fttr0 in br-lan from board.d either.)
	[ -e /sys/firmware/devicetree/base/soc/ethernet@19000000/zte,companion-fttr ] || \
	[ -e /proc/device-tree/soc/ethernet@19000000/zte,companion-fttr ] || \
	[ -d /sys/class/net/fttr0 ] || return 0
	[ -f /etc/config/network ] || return 0

	for sec in $(uci -q show network 2>/dev/null | \
		sed -n 's/^network\.\([^.=]*\)=device$/\1/p'); do
		[ "$(uci -q get "network.$sec.name")" = "br-lan" ] || continue
		# Exact list membership, not a text grep over the whole config
		# (audit N-17: any literal 'fttr0' used to count as bridged).
		has=0
		ports="$(uci -q get "network.$sec.ports")"
		for p in $ports; do
			[ "$p" = "fttr0" ] && has=1
		done
		if zte_fttr_bridge_desired; then
			if [ "$has" = "0" ]; then
				uci -q add_list "network.$sec.ports=fttr0" && \
					ZTE_FTTR_BRIDGE_CHANGED=1
			fi
		else
			if [ "$has" = "1" ]; then
				uci -q del_list "network.$sec.ports=fttr0" && \
					ZTE_FTTR_BRIDGE_CHANGED=1
			fi
		fi
	done

	if [ "$ZTE_FTTR_BRIDGE_CHANGED" = "1" ]; then
		uci -q commit network
		if zte_fttr_bridge_desired; then
			logger -t zte-fttr-bridge \
				"FTTR on: fttr0 added to br-lan (enabled=1, auto_bridge on)"
		else
			logger -t zte-fttr-bridge \
				"FTTR off: fttr0 removed from br-lan"
		fi
	fi
	return 0
}
