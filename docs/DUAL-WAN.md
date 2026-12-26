# Carrier-generic WAN / optional dual-WAN (G7615AV5 / G7615V2)

This firmware targets two models (G7615AV5, G7615V2; separate
board profiles, cross-flash refused) but no single carrier.
Telecom / Mobile / Unicom are all first-class; nothing below is
required for single-WAN use.

## Single WAN (default)

PON registration is configured in LuCI (ZTE PON page): operating
mode (GPON / XG-PON / XGS-PON / EPON / 10G-EPON), SN, LOID +
password, registration ID, vendor/equipment identity. Operator
fields cover all three carriers: `operator_id` accepts e.g.
CTC / CMCC / CUCC, and the EPON OAM profile offers CTC / CMCC /
CUCC / IEEE standard. Shipped defaults (mode xgpon, operator CTC)
are placeholders while PON is disabled, not a carrier lock-in:
set them to your line before enabling PON.

`wan` (PPPoE on `pon`, disabled) + `wan6` (@wan DHCPv6) are the
default skeleton. DHCP or static instead of PPPoE: change the
protocol in LuCI. Carrier VLAN tag: change device to `pon.<vid>`.

Management VLAN (`pon.main.mgmt_vlan`, GPON family only) defaults
to `off`: the OLT-provisioned management host interface is ignored.
This does not affect PON registration, OMCI provisioning of user
services, or PPPoE; it only declines a separate operator/FTTR
management interface (SSH/LuCI on `pon_mgmt`). Set `any` to accept
an operator OLT's management VLAN, `auto` behind a ZWRT FTTR
master. `olt_time` defaults off; NTP is unaffected.

FTTR (`zte_fttr.global.enabled`, default off) controls only the
downstream mini-OLT for slave ONUs and its bridge membership. It
never gates upstream PON registration. Enable it only when
hanging slave ONUs; disabling is reversible at runtime.

## Optional dual WAN (lan1 as WAN2)

`wan2` (DHCP on `lan1`, disabled) + `wan26` (@wan2 DHCPv6) ship
in the skeleton. To use lan1 as a second uplink (e.g. a second
carrier ONT in bridge mode, or direct PPPoE):

1. In LuCI bridge settings, **uncheck** lan1 from br-lan ports
   (do not "disable" lan1 — that can take the whole LAN down).
2. Set wan2 protocol: PPPoE (dual-dial with the PON WAN is
   supported; pon and lan1 have distinct factory MACs), DHCP, or
   static. VLAN tag: device `lan1.<vid>`.
3. Enable wan2. It is already in the wan firewall zone.

Leaving wan2 disabled keeps lan1 an ordinary LAN port; single-WAN
behaviour is identical to a plain ONT-router.

## mwan3 policies

Shipped mwan3 config is fully disabled and names match the
skeleton (wan/wan6/wan2/wan26). Policies: `wan_wan2` /
`wan2_wan` (failover), `balanced` (load balancing by weight —
per-flow distribution, **not** link bonding: a single flow never
exceeds one line's rate), `wan_only` / `wan2_only`. Enable the
interfaces, members' policy and rules you want; tracking uses
public anycast IPs (1.1.1.1 etc.) — replace them if your carrier
blocks or hijacks those. Enabling mwan3 forces flow offloading
off via zte-mwan3-offload-guard, because hardware offload would
bypass policy routing.
