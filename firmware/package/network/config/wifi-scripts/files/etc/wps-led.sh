#!/bin/sh
# WPS session feedback lamp for ZTE ZXHN G7615V2.
# Hooked into the existing rc.wps chain; this is a one-shot helper, not a
# resident daemon. On PBC start the WPS lamp blinks; it goes out when the
# session ends (success via wps_credentials, or both radios time out), with a
# hard fallback cap.

LED=/sys/class/leds/green:wps
BLINK_MS=250
MAX_SEC=150

led_on() {
	[ -e "$LED" ] || return 0
	echo timer > "$LED/trigger"
	echo "$BLINK_MS" > "$LED/delay_on"
	echo "$BLINK_MS" > "$LED/delay_off"
	echo 1 > "$LED/brightness"
}

led_off() {
	[ -e "$LED" ] || return 0
	echo none > "$LED/trigger"
	echo 0 > "$LED/brightness"
}

watch_session() {
	local start to0_base to1_base to0 to1 cred_pid
	start=$(date +%s)
	to0_base=$(logread 2>/dev/null | grep -c "phy0-ap0: WPS-TIMEOUT")
	to1_base=$(logread 2>/dev/null | grep -c "phy1-ap0: WPS-TIMEOUT")

	ubus -S listen wps_credentials 2>/dev/null | while read _creds; do
		led_off
		exit 0
	done &
	cred_pid=$!

	while :; do
		[ "$(($(date +%s) - start))" -ge "$MAX_SEC" ] && break
		to0=$(logread 2>/dev/null | grep -c "phy0-ap0: WPS-TIMEOUT")
		to1=$(logread 2>/dev/null | grep -c "phy1-ap0: WPS-TIMEOUT")
		[ "$to0" -gt "$to0_base" ] && [ "$to1" -gt "$to1_base" ] && break
		sleep 1
	done
	kill "$cred_pid" 2>/dev/null
	led_off
}

case "$1" in
	on)
		led_on
		setsid sh "$0" watch_session </dev/null >/dev/null 2>&1 &
		;;
	off)
		led_off
		;;
	watch_session)
		watch_session
		;;
esac
