# SPDX-License-Identifier: GPL-2.0-only
# Sourced by firewall4 (ACTION=includes) to resync NP WAN port roles on
# direct `fw4 reload` / `/etc/init.d/firewall reload`.
# Failures are logged, not swallowed (audit N-18); the binary itself
# serialises against other callers with flock (N-11).
if [ -x /usr/libexec/zx279133-wan-ports ]; then
	/usr/libexec/zx279133-wan-ports || \
		logger -t zx279133-wan-ports -p daemon.warn \
			"sync failed from fw4 include (rc=$?)"
fi
:
