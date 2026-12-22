# G7615AV5mwan — G7615AV5 production system source collection

Complete source collection for a production-grade G7615AV5 system
(main router + ONT, dual-WAN with mwan3), maintained as a fork of the
full upstream code — not a thin builder. Owner decision 2026-12-22;
see `docs/AUDIT-2026-12-22.md` for the audit that drives the roadmap
(83 findings: Critical 8 / High 22 / Medium 37 / Low 16).

## Layout

| Path | Content |
|---|---|
| `firmware/` | ZWRT-Mod firmware source, pinned import |
| `toolkit/` | ZWRT-G7615AV5 flashing toolkit + BootWeb, pinned import (prebuilt binaries: see `docs/BINARIES.md`) |
| `packages/mwan3/` | dl12345 mwan3 + luci-app-mwan3, pinned import |
| `inputs.lock.json` | Single source of truth: every external input pinned by full commit SHA |
| `docs/` | Audit report, maintenance policy, release discipline, binary provenance |
| `scripts/ci/` | Fail-closed CI gates |

## Workflows

- `bootstrap-import` (manual): idempotent import of pinned components.
- `ci-gates` (push/PR/manual): input-pinning + static discipline gates.
- `build` (manual): candidate Full + mwan3 build from in-repo sources;
  artifacts only, never a Release. Formal releases follow
  `docs/RELEASE.md`.

## Status

Skeleton + pinned import + gates (2026-12-22). Next: P0 structural fixes
(recovery chain / anti-brick, secure defaults), then P1 supply chain and
default behavior, then P2. Historical thin-builder pre-releases are kept
for reference and are untested/superseded.
