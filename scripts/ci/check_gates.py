#!/usr/bin/env python3
"""Fail-closed CI gates: input pinning + static workflow discipline.

Layer 1 (input): inputs.lock.json is well-formed, every required entry is
present, every pin is a full 40-hex commit SHA, firmware/feeds.conf.default
matches the lockfile feeds section exactly, the CVE-sync LEDE default
matches the lockfile, and every `uses:` in our workflows is pinned to the
SHA recorded in the lockfile.
Layer 2 (static): no floating clone/feed/download refs in our workflows
(any `git clone`, curl/wget downloads, `;<branch>` feed refs), no
scheduled workflows, no release publishing or git push outside the
bootstrap import, no cache saves except success-gated cache/save steps,
no prefix restore-keys, checkout must set persist-credentials: false
(per checkout, except bootstrap import), and contents: write is allowed
only in the bootstrap import workflow.
Layer 3 (inventory): docs/binary-inventory.txt covers every prebuilt
binary under toolkit/ and every listed hash matches the file on disk;
scripts/ci/expected-packages.txt matches the .config package set in
build.yml.
Product/cache layers run in the candidate build workflow (manifest and
image checks via check_product.py, lockfile-hashed cache keys saved only
on success).

P1 hardening (2026-12-22, audit F1-F5/F7/F9): each rule below was added
with a counterexample that the previous gate silently passed (HEAD clone,
`git clone -b`, mixed pinned+floating feed lines, contents: write +
schedule + `gh release` in a new workflow, persist-credentials: true
masked by a comment, floating feeds.conf.default, empty lockfile
sections, failure()-gated cache save, quoted 'schedule': key, curl
tarball). Unparsed or unexpected shapes fail closed, never skip.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r"^[0-9a-f]{40}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
errors = []


def err(msg):
    errors.append(msg)


lock_path = ROOT / "inputs.lock.json"
try:
    lock = json.loads(lock_path.read_text())
except Exception as e:  # noqa: BLE001
    print(f"::error::inputs.lock.json unreadable: {e}")
    sys.exit(1)

REQUIRED = {
    "components": {"firmware", "toolkit", "mwan3", "luci-app-mwan3"},
    "external_build_inputs": {
        "coolsnowwolf-luci",
        "coolsnowwolf-lede",
        "luci-theme-winbox",
        "openwrt-third",
    },
    "feeds": {"packages", "luci", "routing", "telephony"},
}
for section, required in REQUIRED.items():
    entries = lock.get(section)
    if not isinstance(entries, dict) or not entries:
        err(f"lockfile section {section} missing or empty")
        continue
    missing = required - set(entries)
    if missing:
        err(f"lockfile section {section} missing entries: {sorted(missing)}")
    for name, spec in entries.items():
        if not isinstance(spec, dict) or not SHA.match(spec.get("commit", "")):
            err(f"{section}.{name}: commit is not a full 40-hex SHA")
        if not REPO.match(spec.get("repo", "")):
            err(f"{section}.{name}: repo is not owner/name")
        if section == "components" and not spec.get("dest"):
            err(f"{section}.{name}: missing dest")
actions = lock.get("github_actions")
if not isinstance(actions, dict) or not actions:
    err("lockfile section github_actions missing or empty")
else:
    for name, sha in actions.items():
        if not SHA.match(sha):
            err(f"github_actions.{name}: not a full 40-hex SHA")

# feeds.conf.default must match the lockfile feeds section exactly.
feeds_path = ROOT / "firmware" / "feeds.conf.default"
if not feeds_path.is_file():
    err("firmware/feeds.conf.default missing")
else:
    seen = {}
    for ln in feeds_path.read_text().splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"src-git\s+(\S+)\s+https://github\.com/(\S+)\.git\^([0-9a-f]{40})$", ln)
        if not m:
            err(f"feeds.conf.default: unpinned or unparsed line: {ln!r}")
            continue
        seen[m.group(1)] = (m.group(2), m.group(3))
    for name, spec in lock.get("feeds", {}).items():
        if seen.get(name) != (spec.get("repo"), spec.get("commit")):
            err(f"feeds.conf.default: {name} != lockfile pin {spec.get('repo')}@{spec.get('commit')}")
    extra = set(seen) - set(lock.get("feeds", {}))
    if extra:
        err(f"feeds.conf.default: feeds not in lockfile: {sorted(extra)}")

# CVE-sync script default must match the lockfile LEDE pin.
cve_path = ROOT / "toolkit" / "scripts" / "apply_upstream_cve_updates.sh"
lede_pin = lock.get("external_build_inputs", {}).get("coolsnowwolf-lede", {}).get("commit", "")
if not cve_path.is_file():
    err("toolkit/scripts/apply_upstream_cve_updates.sh missing")
elif lede_pin and lede_pin not in cve_path.read_text():
    err("apply_upstream_cve_updates.sh: LEDE default != lockfile coolsnowwolf-lede pin")

wf_dir = ROOT / ".github" / "workflows"
workflows = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
if not workflows:
    err("no workflows found")

for wf in workflows:
    text = wf.read_text()
    lines = text.splitlines()
    code_lines = [ln for ln in lines if not ln.lstrip().startswith("#")]
    code = "\n".join(code_lines)
    uses_lines = [ln for ln in lines if re.search(r"^\s*-?\s*uses:", ln)]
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
        if action_path == "actions/cache":
            err(f"{wf.name}: combined actions/cache auto-saves in post; use restore/save")
    if matched != len(uses_lines):
        err(f"{wf.name}: {len(uses_lines) - matched} uses: line(s) unparsed, refusing to skip pin check")
    # Floating inputs: root workflows fetch by locked SHA via git init+fetch;
    # any clone or direct download is a new input path and must be reviewed.
    if re.search(r"\bgit\s+clone\b", code):
        err(f"{wf.name}: git clone forbidden (fetch locked SHA from inputs.lock.json)")
    if re.search(r"\b(curl|wget)\s+(-\S|https?://)", code):
        err(f"{wf.name}: curl/wget download forbidden (pin the input in inputs.lock.json)")
    for ln in code_lines:
        if "src-git" in ln:
            if re.search(r"src-git[^\n]*;[A-Za-z]", ln):
                err(f"{wf.name}: floating feed ref: {ln.strip()!r}")
            elif not re.search(r"src-git[^\n]*(\^[0-9a-f]{40}|\^\$\{PIN_[A-Z_]+\})", ln):
                err(f"{wf.name}: src-git line without locked pin: {ln.strip()!r}")
    if "restore-keys" in code:
        err(f"{wf.name}: prefix restore-keys forbidden")
    # Cache saves must be explicitly success-gated (success() on the step).
    for i, ln in enumerate(lines):
        if "actions/cache/save@" in ln:
            window = "\n".join(lines[max(0, i - 4):i + 1])
            if "success()" not in window:
                err(f"{wf.name}:{i + 1}: cache/save step without success() gate")
    if re.search(r"if:[^\n]*(always\(\)|failure\(\))", code) and "cache" in code.lower():
        err(f"{wf.name}: always()/failure() gated step in a workflow using cache")
    if "--clobber" in code:
        err(f"{wf.name}: release asset overwrite forbidden")
    if wf.name != "bootstrap-import.yml":
        if re.search(r"\bgh\s+release\b", code):
            err(f"{wf.name}: gh release forbidden outside bootstrap import (docs/RELEASE.md)")
        if re.search(r"\bgit\s+push\b", code):
            err(f"{wf.name}: git push forbidden outside bootstrap import")
        if re.search(r"contents:\s*write", code):
            err(f"{wf.name}: contents: write allowed only in bootstrap-import.yml")
        checkouts = len(re.findall(r"actions/checkout@", code))
        persists_false = len(re.findall(r"persist-credentials:\s*false", code))
        if re.search(r"persist-credentials:\s*true", code):
            err(f"{wf.name}: persist-credentials: true forbidden outside bootstrap import")
        if checkouts and persists_false < checkouts:
            err(f"{wf.name}: {checkouts} checkout(s) but {persists_false} persist-credentials: false")
    if "permissions:" not in code:
        err(f"{wf.name}: permissions not explicit")
    if re.search(r"^\s*['\"]?schedule['\"]?\s*:", code, re.M) or re.search(
        r"^\s*on:\s*\[[^\]]*schedule", code, re.M
    ):
        err(f"{wf.name}: scheduled workflows forbidden (no auto-build/publish, audit F4)")

# Binary inventory: coverage + hash match (audit F9).
inv_path = ROOT / "docs" / "binary-inventory.txt"
if not inv_path.is_file():
    err("docs/binary-inventory.txt missing")
else:
    listed = {}
    for ln in inv_path.read_text().splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^([0-9a-f]{64})\s+(\S.*)$", ln)
        if not m:
            err(f"binary-inventory.txt: unparsed line: {ln!r}")
            continue
        listed[m.group(2)] = m.group(1)
    binary_exts = {".exe", ".bin", ".uImage", ".img", ".itb", ".b64"}
    source_exts = {".c", ".h", ".py", ".md", ".sh", ".txt", ".json", ".yml"}
    toolkit = ROOT / "toolkit"
    if toolkit.is_dir():
        for p in sorted(toolkit.rglob("*")):
            if p.is_file() and p.suffix not in source_exts and (p.suffix in binary_exts or "tools" in p.relative_to(toolkit).parts):
                rel = p.relative_to(ROOT).as_posix()
                if rel not in listed:
                    err(f"binary-inventory.txt: prebuilt file not inventoried: {rel}")
    for rel, want in listed.items():
        p = ROOT / rel
        if not p.is_file():
            err(f"binary-inventory.txt: listed file missing: {rel}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != want:
            err(f"binary-inventory.txt: hash mismatch: {rel}")

# Expected package set must match build.yml .config (audit F5/F6 drift).
exp_path = ROOT / "scripts" / "ci" / "expected-packages.txt"
build_path = wf_dir / "build.yml"
if not exp_path.is_file():
    err("scripts/ci/expected-packages.txt missing")
elif build_path.is_file():
    expected = {
        ln.strip()
        for ln in exp_path.read_text().splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }
    configured = set(re.findall(r"CONFIG_PACKAGE_([A-Za-z0-9_-]+)=y", build_path.read_text()))
    if expected != configured:
        err(
            "expected-packages.txt != build.yml .config packages: "
            f"only-expected={sorted(expected - configured)} "
            f"only-configured={sorted(configured - expected)}"
        )

for required in ("firmware", "toolkit", "packages/mwan3"):
    if not (ROOT / required).is_dir():
        err(f"missing component directory: {required} (run bootstrap-import)")

if errors:
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1)
print(f"gates OK: {len(workflows)} workflows, lockfile pins verified")
