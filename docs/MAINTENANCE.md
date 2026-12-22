# Maintenance policy

This repository is the complete source collection for a production G7615AV5
system (owner decision, 2026-12-22). It is no longer a thin builder that
clones floating upstreams at build time.

## Layout

- `firmware/` — ZWRT-Mod firmware source (imported at the commit pinned in
  `inputs.lock.json`; upstream licenses preserved verbatim).
- `toolkit/` — ZWRT-G7615AV5 flashing toolkit + BootWeb (pinned import;
  contains prebuilt binaries, see `docs/BINARIES.md`).
- `packages/mwan3/` — dl12345 mwan3 + luci-app-mwan3 (pinned import).
- `inputs.lock.json` — single source of truth for every external input.
- `docs/` — audit report, this policy, release discipline, binary provenance.
- `scripts/ci/` — fail-closed CI gate checks.

## Rules

1. **No floating inputs.** Every external input (source component, feed,
   theme, GitHub Action) is pinned by full commit SHA in
   `inputs.lock.json`. CI fails closed on branch refs, `HEAD`, mutable tags,
   or unpinned `uses:`.
2. **Upstream sync is explicit.** Syncing fxfall/ZWRT, vhu231/ZWRT-Mod or the
   toolkit means: update the pin in `inputs.lock.json`, review the diff and
   affected surfaces, pass CI gates, then merge. Never auto-follow upstream
   HEAD and never auto-publish.
3. **Structural fixes only.** Fix root causes (single layout description,
   transactional sysupgrade, secure defaults), not per-board patches.
   Local fixes are separate commits stating the audit finding they close
   (see `docs/AUDIT-2026-12-22.md`) and their upstream correspondence.
4. **Least privilege CI.** Jobs default to `contents: read`; only the
   manually dispatched bootstrap import job may write contents.
   `actions/checkout` always uses `persist-credentials: false` except where
   the job's sole purpose is committing the import.
5. **Cache discipline.** Cache keys include the `inputs.lock.json` hash;
   no prefix `restore-keys` fallback onto executable artifacts; caches are
   saved only on success, never `always()`.
6. **Release discipline** is in `docs/RELEASE.md`. Automatic builds produce
   candidates only; formal releases need owner approval + real-device
   acceptance. Release assets are immutable — never overwrite a tag.
