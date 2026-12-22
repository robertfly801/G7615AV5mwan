# SPDX-License-Identifier: GPL-2.0-only
# Invoked by /etc/init.d/network init_switch() on start/restart/reload so CLI
# `/etc/init.d/network reload` converges PPPoE/Static/DHCP hardware WAN port
# roles right after netifd detaches the port from br-lan without blocking boot.
# The binary serialises concurrent callers with flock and re-reads UCI
# inside the lock (audit N-11); the second run 1s later only covers
# netifd detach timing. Failures are logged, not swallowed (N-18).
setup_switch() {
	[ -x /usr/libexec/zx279133-wan-ports ] || return 0
	(
		/usr/libexec/zx279133-wan-ports >/dev/null 2>&1 || \
			logger -t zx279133-wan-ports -p daemon.warn \
				"sync failed from network init_switch (rc=$?)"
		sleep 1
		/usr/libexec/zx279133-wan-ports >/dev/null 2>&1 || \
			logger -t zx279133-wan-ports -p daemon.warn \
				"sync retry failed from network init_switch (rc=$?)"
	) >/dev/null 2>&1 &
	return 0
}
