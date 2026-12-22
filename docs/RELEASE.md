# Release discipline

Derived from the 2026-12-22 audit (findings F4/F5, S-07) and owner decision
to turn this repository into a production system.

- Automatic/manual CI builds produce **candidate artifacts only**
  (workflow artifacts with retention). They never create or update a
  GitHub Release and never overwrite an existing tag or asset
  (no `--clobber`).
- A formal release requires, in order:
  1. CI gates green (input, static, product, cache discipline).
  2. Real-device acceptance record: flash, sysupgrade keeping config,
     power-loss interruption, Reset/BootWeb recovery, dual-WAN failover
     and carrier split, PON registration.
  3. Owner approval.
- Recovery capability is a release blocker: BootWeb button entry,
  long-press Reset firstboot, failsafe networking, and config self-healing
  must all be verified on device before a formal release.
- Release assets ship with `SHA256SUMS` and the input manifest
  (`inputs.lock.json` snapshot: upstream commits for every component).
  Firmware version = upstream baseline tag + local revision.
- Historical pre-releases published by the former thin-builder workflow
  are kept as-is for reference; they are untested and superseded.
