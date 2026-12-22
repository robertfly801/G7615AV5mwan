# P2 acceptance checklist (2026-12-23)

Code merged to main (5 commits, gates green); none of the below is
device-verified yet. Audit scope: Medium 37 + Low 16 = 53 items.
Already closed by P0/P1 (verified, no new code): N-17, S-12 (residual
floating fallback removed in P2), N-10 pinning part.
Fixed in P2 (code + local counterexample/harness): M2 M3 M4* M5 M7
L1 L2 L3, N-08..N-16 N-18, F3-02..F3-06 F3-08 F3-09 F3-11 F3-12,
F7 F8 F9 F10 F11 F12, S-05 S-06 S-08 S-09 S-11 S-13 S-14 S-15 S-17,
partial: S-07 S-10 S-16.
* M4: mtd_flash.c whitelist only takes effect after rebuilding
  mtd_flash_aarch64 + inventory update (owner approval, binary policy).

## Unclosed (not pretending otherwise)
- M1 middle partition split: BootWeb FDT patcher matching unconfirmed,
  split risks brick. Guards added (middle RW, other five RO asserted);
  split plan needs bench FDT export first. Owner decision.
- M6 BootWeb page partition labels: no source. README warning + table.
- F3-07 10G-EPON SYM stall watchdog: SYM register offsets unestablished,
  not guessed. LuCI warning added. Needs device measurement.
- F3-10 NPU/WOE/flowtable vs fwmark: unproven statically. Test plan:
  dual-WAN + mwan3 failover + Prism, offload on/off, conntrack + capture
  confirm old flows follow new WAN / carrier mark. Pre-production gate.
- S-07/S-10 image/BootWeb signing: key scheme owner decision.
- S-16 daemon de-privilege/ujail: prerequisites table in
  docs/SECURITY-DEFAULTS.md; not hard-changed unmeasured.
- F3-11 respawn alert marker /tmp/zte-respawn/*.alert: LuCI display
  not wired yet.
- BootWeb no-source gaps from P0 (C2 web interlock, H6 API auth,
  H7 patcher, H2 trial fallback) remain open.

## Owner decisions pending
Toolchain cache keep/remove; manifest version baseline; attestation/
signing + apk key; prebuilt binary source-ization (incl. mtd_flash
rebuild); runner image pinning; middle split (M1); roompon pairing
rollout + LuCI UI; daemon ujail project; Prism fail-closed checksum
asset availability; wsl local build no longer follows next by default.

## Device acceptance (after TTL recovery, with P0/P1 lists)
- [ ] Fresh boot: service whitelist (no UPnP/TTYD/Samba/vlmcsd/usteer
      listening), fullcone off, ss -tulnp matches whitelist.
- [ ] keep-config sysupgrade: NTP/vsftpd/lan segment/mwan3 user config
      not overwritten; tuning/whitelist markers respected.
- [ ] mwan3 unconfigured: no policy rules; dual WAN failover + F3-10
      offload/mark measurement.
- [ ] PON: illegal mode / overlong LOID refused, no laser; XEPON legal
      config registers; pond stop quiesces laser; respawn exhaustion
      alert + laser off.
- [ ] FTTR (if enabled): BIP burst no longer relocks on single tick;
      lease held by other process -> laser stays off; concurrent
      start/stop consistent.
- [ ] Prism core download without checksum asset refused; https only.
- [ ] Lumen new rule: TLS verify on, WAN port closed by default.
- [ ] zte-boot status on corrupted ZXBW/BootWeb reports corrupt, not
      owrt/installed; update-bootweb requires unsigned acknowledgement.
- [ ] flash script: two candidate packages -> hard error; host key
      change across stages -> warning; wizard + blank SSH refused.
- [ ] Candidate build: check_product --bootweb-tree assertions pass;
      build-inputs.json schema 2 complete; version string shows
      upstream tag + build number.
- [ ] DUID constant across cold boots, equals factory MAC derivation;
      telecom/mobile PD both issued.
