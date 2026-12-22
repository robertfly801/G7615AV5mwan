#!/usr/bin/env python3
"""Fail-closed CI gates: input pinning + static workflow discipline.

Layer 1 (input): inputs.lock.json is well-formed, every pin is a full
40-hex commit SHA, and every `uses:` in our workflows is pinned to the
SHA recorded in the lockfile.
Layer 2 (static): no floating clone/feed refs in our workflows
(branch clone, `;main`, `--branch`), no schedule-triggered publishing,
no `always()` cache saves, no prefix restore-keys, checkout must set
persist-credentials: false except in the bootstrap import workflow,
and job permissions must be explicit.
Product/cache layers run in the candidate build workflow (manifest and
image checks, lockfile-hashed cache keys saved only on success).
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r"^[0-9a-f]{40}$")
errors = []


def err(msg):
    errors.append(msg)


lock_path = ROOT / "inputs.lock.json"
try:
    lock = json.loads(lock_path.read_text())
except Exception as e:  # noqa: BLE001
    print(f"::error::inputs.lock.json unreadable: {e}")
    sys.exit(1)

for section in ("components", "external_build_inputs"):
    for name, spec in lock.get(section, {}).items():
        if not SHA.match(spec.get("commit", "")):
            err(f"{section}.{name}: commit is not a full 40-hex SHA")
        if not spec.get("repo"):
            err(f"{section}.{name}: missing repo")
for name, sha in lock.get("github_actions", {}).items():
    if not SHA.match(sha):
        err(f"github_actions.{name}: not a full 40-hex SHA")

wf_dir = ROOT / ".github" / "workflows"
workflows = sorted(wf_dir.glob("*.yml"))
if not workflows:
    err("no workflows found")

for wf in workflows:
    text = wf.read_text()
    uses_lines = [ln for ln in text.splitlines() if re.search(r"^\s*-?\s*uses:", ln)]
    matched = 0
    for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)", text):
        matched += 1
        action_path, ref = m.groups()
        # Subpath actions (actions/cache/restore) pin to their repo entry.
        action = "/".join(action_path.split("/")[:2])
        pinned = lock.get("github_actions", {}).get(action)
        if pinned is None:
            err(f"{wf.name}: action {action} not in lockfile")
        elif ref != pinned:
            err(f"{wf.name}: {action_path}@{ref} != lockfile pin {pinned}")
    if matched != len(uses_lines):
        err(f"{wf.name}: {len(uses_lines) - matched} uses: line(s) unparsed, refusing to skip pin check")
    if re.search(r"git clone[^\n]*--branch", text):
        err(f"{wf.name}: floating branch clone")
    if ";main" in text or "src-git" in text and re.search(r"src-git[^\n]*;[A-Za-z]", text):
        # src-git with ^<sha> is allowed; ;<branch> is not
        if not re.search(r"src-git[^\n]*\^[0-9a-f]{40}", text):
            err(f"{wf.name}: floating feed ref")
    if "always()" in text and "cache" in text.lower():
        err(f"{wf.name}: always() cache save forbidden")
    if "restore-keys" in text:
        err(f"{wf.name}: prefix restore-keys forbidden")
    if "--clobber" in text:
        err(f"{wf.name}: release asset overwrite forbidden")
    if wf.name != "bootstrap-import.yml" and "actions/checkout" in text:
        if "persist-credentials: false" not in text:
            err(f"{wf.name}: checkout without persist-credentials: false")
    if "permissions:" not in text:
        err(f"{wf.name}: permissions not explicit")
    if wf.name == "build.yml" and "schedule:" in text:
        err("build.yml: scheduled auto-build/publish forbidden")

for required in ("firmware", "toolkit", "packages/mwan3"):
    if not (ROOT / required).is_dir():
        err(f"missing component directory: {required} (run bootstrap-import)")

if errors:
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1)
print(f"gates OK: {len(workflows)} workflows, lockfile pins verified")
