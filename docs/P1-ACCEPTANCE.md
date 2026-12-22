# P1 acceptance checklist (2026-12-22)

Code merged to main; none of the below is device-verified yet.

## Supply chain (F1-F12)
- [ ] Next candidate build: check_product manifest full check passes or
      virtual-package diffs are reviewed via explicit manifest-exempt lines.
- [ ] build-inputs.json present in artifact.

## FTTR/Mesh default off (F3-01/N-07)
- [ ] Fresh Full boot: mini-OLT laser off, Mesh controller off.
- [ ] 91-zmesh-edition honours edition='off' as no-op (script not in repo).
- [ ] Enable then disable FTTR: fttr0 leaves br-lan; keep-config upgrade
      does not re-add it.

## mwan3/offload guard (N-04)
- [ ] Enable mwan3: flow_offloading(_hw)/fullcone forced 0, originals recorded.
- [ ] Disable mwan3: originals restored. Manual re-enable reverted + logged.
- [ ] NPU fnoffload vs fwmark interaction measured during failover test.

## wan skeleton (N-06)
- [ ] Fresh boot has wan(pon/pppoe/metric10/disabled), wan6, wan2(lan1/dhcp/
      metric20/disabled) in wan zone; deleting one is not undone by upgrade.

## First-boot wizard (S-01/S-02 residual)
- [ ] Clean flash: wizard reachable on wired LAN, /cgi-bin/luci/ and /ubus 404,
      WiFi not broadcasting, SSH blank password refused.
- [ ] Set password with WiFi on/off paths; LuCI/SSH/WiFi state after.
- [ ] keep-config upgrade does not re-trigger; Reset/failsafe/serial recovery work.
- [ ] setup CGI executable bit (100755) in image.
