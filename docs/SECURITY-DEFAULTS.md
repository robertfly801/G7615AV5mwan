# Security defaults (audit face 5, P2: S-05..S-17)

Status after the P2 security pass. Items marked **owner decision** are
deliberately not implemented: they need a key-management choice first.

## Default services (S-05)

Installed-but-off by default, enforced once per fresh install by
`toolkit/files/etc/uci-defaults/96-zwrt-service-whitelist` (that script is
the single source of truth; this table mirrors it):

| Service | Why off by default |
|---|---|
| miniupnpd | LAN programs could open WAN mappings (secure_mode preset on) |
| ttyd | browser root shell, second login surface |
| samba4 / wsdd2 | SMB sharing is opt-in |
| vlmcsd | KMS emulator exposure/compliance |
| usteer | extra LAN listener |
| vsftpd | FTP (already off since the tuning overlay) |

Enable later in LuCI plus `/etc/init.d/<svc> enable && start`.
Keep-config upgrades do not re-disable owner-enabled services.

## Network defaults (S-06, S-09, S-11)

- FullCone NAT defaults to `0` (`firewall.config`); enable per need.
- Lumen: backend TLS verification on (`tls_insecure` default `0`) and
  automatic WAN firewall opening off (`open_fw` default `0`) for both
  proxy and port-forward rules. Existing rules keep their saved values.
- RoomPON: still starts only when FTTR is enabled (`require_fttr=1`,
  FTTR itself defaults off since P1). Fresh installs additionally require
  pairing: only MACs in `list paired_mac` may register
  (`require_pairing '1'` in the shipped config). Kept old configs have no
  `require_pairing` option and keep working unpaired until the owner
  fills the list and sets it to `1`. MACs are spoofable on a LAN, so
  pairing is a gate against accidental/foreign registration, not
  authentication; FTTR slaves and their clients remain LAN-trusted.

## Downloads & updates (S-07, S-08, S-13, S-17)

- fwupdate: `auto_check` off by default, repo is this project
  (`robertfly801/G7615AV5mwan`), and only assets naming `g7615av5` +
  `sysupgrade` with a SHA-256 digest over https are accepted.
- Prism core download is fail-closed: no SHA256SUMS, no matching entry,
  or a failed checksum download refuses the install. GitHub proxy,
  subscription and custom data URLs must be https; redirects to http are
  refused. The downloaded core is still executed once for its version
  self-test after checksum verification (and an admin-uploaded core is
  executed for the same check) — see S-16 note below.
- flowproxy list downloads: https only, certificate verification is
  never skipped, no curl/uclient-fetch/wget means fail closed.
- apk distfeeds are no longer rewritten to a third-party mirror; units
  rewritten to the old hardcoded mirror are restored to the shipped
  ImmortalWrt source. That source is generic: do not mix-install kmod
  packages against this custom kernel.

## Signing — owner decision (S-07 residual, S-10)

Not implemented, by design, until the owner picks a key scheme
(who holds the private key, where signing happens in CI, rotation and
revocation, recovery if the key is lost):

- sysupgrade image signing (`ucert` + `REQUIRE_IMAGE_SIGNATURE=1`).
  Until then, digest checks only prove the image matches the release
  metadata, not that the project produced it.
- BootWeb `middle` partition: `zte-boot update-bootweb` verifies CRC32
  and image identity only. It now refuses to run without the explicit
  `--i-understand-unsigned` acknowledgement. The partition stays RW
  because mode switching needs it; root compromise can still replace
  the recovery console. Signing the BootWeb image with the same future
  key scheme is the structural fix.

## Credentials & backups (S-14, S-15)

- TP-Link mesh nodes with no password get a fresh random password at
  upgrade time (never a known default), reported in the upgrade state
  message; the state file is `0600`. `tp-check` no longer mutates the
  node. Nodes already set to the old known default need that password
  supplied by the user (or a factory reset) — there is no silent
  rotation path in the vendor protocol that we have verified.
- Toolkit flashing: the Telnet password travels to the backup
  subprocess over stdin (`--telnet-pass-stdin`), not argv; it is no
  longer printed. Backup directories are `0700`, files `0600` via
  umask. Residual: the factory web password is still passed to the
  closed `zteOnu` helper as an argument (its interface offers no stdin
  mode we know of) and factory defaults remain in the scripts for the
  stock-firmware stage.

## Daemon privilege (S-16) — analysed, not hard-changed

No daemon was moved to a non-root user or jail in this pass: the
prerequisites are not verified on device and a wrong guess breaks
FTTR/mesh/proxy function. Per daemon:

| Daemon | Why it is root today | What dropping privilege needs |
|---|---|---|
| zte-roompond | `SO_BINDTODEVICE`, ubus, state file in `/var/run` | CAP_NET_RAW or drop bind-to-device, ubus ACL for the user, pre-created state dir |
| lumend | binds 80/443, TLS keys in `/etc/lumen` | CAP_NET_BIND_SERVICE, key/state dirs owned by service user, nft work already split into root `lumen-ctl` |
| prism core | TUN device, routing/nft | generally needs root; jail with device allowlist is the realistic option |
| zte-fttrd / zte-meshd | PON/optical ioctls, bridge/Wi-Fi control | hardware access audit first |
| zte-auditd | packet capture | CAP_NET_RAW + capture device ACL; defaults now also `log_dns=0`, `quic_decrypt=0`, still disabled |

`procd-ujail` is not in the Full seed; adding it plus per-daemon jail
parameters (mounts, devices, seccomp profile) is a device-verified
follow-up, not a blind config change.

## Supply chain (S-12)

P1 pinned the three formerly floating inputs in `inputs.lock.json`;
this pass removes the remaining floating fallbacks in the local build
scripts — a missing pin is now a hard error instead of a branch/HEAD
clone. Residual, by design: a local `ZWRT_SRC`/`WINBOX_SRC` tree or
`ZWRT_BRANCH` override is the builder's own choice and is announced as
non-locked; CI candidate builds are the locked path.
