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

P2 hardening (audit F7-F12): nested toolkit workflows' actions are pinned
to the same lockfile SHAs (they are inert under toolkit/ but must not
become a floating publish path if moved), runner labels are dated
ubuntu-XX.YY (never *-latest), root workflows take no workflow_dispatch
inputs (a new input needs a whitelist validation reviewed with this gate),
the publish-from-repo copy keeps its tag whitelist + sha256 verification
and no-clobber rule, build.yml keeps recording runner/apt/tool versions
and the version string into build-inputs.json, the WSL scripts keep the
ZWRT_UNLOCKED opt-in for floating inputs, the CVE procd hash comment
cannot diverge from the code value, and toolkit/tools/sha256sums.txt
agrees with docs/binary-inventory.txt. Each rule has a counterexample in
the P2 face-4 notes; unparsed shapes fail closed.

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

# --- P2 (audit F7/F12): runner labels + dispatch inputs, root workflows ---
for wf in workflows:
    text = wf.read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for m in re.finditer(r"^\s*runs-on:\s*(\S+)\s*$", code, re.M):
        if not re.fullmatch(r"ubuntu-\d{2}\.\d{2}", m.group(1)):
            err(f"{wf.name}: runs-on {m.group(1)!r} is not a dated ubuntu-XX.YY label (audit F7)")
    if "runs-on:" in code and not re.search(r"^\s*runs-on:\s*\S+\s*$", code, re.M):
        err(f"{wf.name}: runs-on line unparsed, refusing to skip runner check")
    # No dispatch inputs in root workflows: an input is an unvalidated ref
    # until a whitelist check is reviewed together with this gate (F12).
    if re.search(r"workflow_dispatch:\s*\n\s+inputs:", code):
        # Sole reviewed exception (2026-12-26 multi-model): build.yml
        # board choice input, whitelist-validated in-workflow before
        # checkout and again at the product gate. Any other input
        # shape fails closed.
        ok = (
            wf.name == "build.yml"
            and "type: choice" in code
            and "- g7615av5" in code and "- g7615v2" in code
            and code.count("g7615av5|g7615v2") >= 2
            and code.count("inputs.board") >= 2
            and len(re.findall(r"^\s{6}\w+:\s*$", code, re.M)) >= 1
        )
        # Exactly one input definition (board) under workflow_dispatch.
        # Line scan (no nested-quantifier regex over the whole file):
        # collect 6-space input definitions under workflow_dispatch.
        defs = []
        in_dispatch = in_inputs = False
        for ln in code.splitlines():
            if re.match(r"^on:\s*$", ln):
                in_dispatch = True
                continue
            if in_dispatch and re.match(r"^\S", ln):
                break
            if in_dispatch and re.match(r"^\s+inputs:\s*$", ln):
                in_inputs = True
                continue
            if in_inputs:
                dm = re.match(r"^ {6}(\w+):\s*$", ln)
                if dm:
                    defs.append(dm.group(1))
        ok = ok and defs == ["board"]
        if not ok:
            err(f"{wf.name}: workflow_dispatch inputs forbidden without whitelist validation in this gate (audit F12)")

# --- P2 (audit F7/F9/F12): nested toolkit workflows ---
# GitHub only executes the root .github/workflows/, so toolkit/.github is
# inert today; pinning + no-clobber keep it from becoming a floating
# publish path if it is ever moved. Full root discipline (contents: write,
# git push, floating source) is NOT claimed for the toolkit build copy:
# that is exactly why it must stay nested (see its header note).
tk_wf_dir = ROOT / "toolkit" / ".github" / "workflows"
tk_workflows = sorted(tk_wf_dir.glob("*.yml")) + sorted(tk_wf_dir.glob("*.yaml")) if tk_wf_dir.is_dir() else []
if not tk_workflows:
    err("toolkit/.github/workflows missing (expected the inert upstream copies)")
for wf in tk_workflows:
    text = wf.read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    uses_lines = [ln for ln in text.splitlines() if re.search(r"^\s*-?\s*uses:", ln)]
    matched = 0
    for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)", text):
        matched += 1
        action_path, ref = m.groups()
        action = "/".join(action_path.split("/")[:2])
        pinned = lock.get("github_actions", {}).get(action)
        if pinned is None:
            err(f"toolkit/{wf.name}: action {action} not in lockfile")
        elif ref != pinned:
            err(f"toolkit/{wf.name}: {action_path}@{ref} != lockfile pin {pinned}")
    if matched != len(uses_lines):
        err(f"toolkit/{wf.name}: {len(uses_lines) - matched} uses: line(s) unparsed, refusing to skip pin check")
    if "--clobber" in code:
        err(f"toolkit/{wf.name}: release asset overwrite forbidden (audit F4/F9)")
    for m in re.finditer(r"^\s*runs-on:\s*(\S+)\s*$", code, re.M):
        if not re.fullmatch(r"ubuntu-\d{2}\.\d{2}", m.group(1)):
            err(f"toolkit/{wf.name}: runs-on {m.group(1)!r} is not a dated ubuntu-XX.YY label (audit F7)")

# Publish-from-repo copy must keep tag whitelist + hash verification (F9/F12).
pub_path = tk_wf_dir / "publish-release-from-repo.yml"
if not pub_path.is_file():
    err("toolkit/.github/workflows/publish-release-from-repo.yml missing")
else:
    pub = pub_path.read_text()
    for marker in (r"^v[0-9]{4}", "sha256sum -c sha256sums", "sha256sum -c tools/sha256sums.txt",
                   "persist-credentials: false"):
        if marker not in pub:
            err(f"publish-release-from-repo.yml: required F9/F12 marker missing: {marker!r}")

# --- P2 (audit F7/F8): build.yml provenance recording must not regress ---
build_text = (wf_dir / "build.yml").read_text() if (wf_dir / "build.yml").is_file() else ""
for marker in ("build-inputs.json", "runner_image_version", "runner_label",
               "apt_versions", "apt-versions-full.txt", "tool-versions.txt",
               "version_string", "CONFIG_VERSION_NUMBER", "ImageVersion"):
    if marker not in build_text:
        err(f"build.yml: required F7/F8 provenance marker missing: {marker!r}")
dep_path = ROOT / ".github" / "dependabot.yml"
if not dep_path.is_file() or "github-actions" not in dep_path.read_text():
    err(".github/dependabot.yml missing or not covering github-actions (audit F7)")

# --- P2 (audit F10): WSL floating inputs stay explicit opt-in ---
for rel in ("toolkit/scripts/wsl_build_common.sh", "toolkit/scripts/wsl_build_g7615av5_full.sh"):
    p = ROOT / rel
    if not p.is_file():
        err(f"{rel} missing")
        continue
    t = p.read_text()
    if "ZWRT_UNLOCKED" not in t or "NON-LOCKED" not in t:
        err(f"{rel}: ZWRT_UNLOCKED opt-in / NON-LOCKED marking missing (audit F10)")

# --- P2 (audit F11): CVE procd hash comment must equal the code value ---
if cve_path.is_file():
    hashes = set(re.findall(r"\b[0-9a-f]{64}\b", cve_path.read_text()))
    if len(hashes) != 1:
        err(f"apply_upstream_cve_updates.sh: expected exactly one distinct 64-hex hash (comment == code), found {len(hashes)} (audit F11)")

# --- P2 (audit F9): toolkit/tools/sha256sums.txt agrees with inventory ---
inv_path = ROOT / "docs" / "binary-inventory.txt"
sums_path = ROOT / "toolkit" / "tools" / "sha256sums.txt"
if not sums_path.is_file():
    err("toolkit/tools/sha256sums.txt missing (audit F9)")
else:
    sums = {}
    for ln in sums_path.read_text().splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^([0-9a-f]{64})\s+(tools/\S.*)$", ln)
        if not m:
            err(f"toolkit/tools/sha256sums.txt: unparsed line: {ln!r}")
            continue
        sums["toolkit/" + m.group(2)] = m.group(1)
    inv_tools = {}
    if inv_path.is_file():
        for ln in inv_path.read_text().splitlines():
            m = re.match(r"^([0-9a-f]{64})\s+(toolkit/tools/\S.*)$", ln.strip())
            if m:
                inv_tools[m.group(2)] = m.group(1)
    if sums != inv_tools:
        err(f"toolkit/tools/sha256sums.txt != binary-inventory toolkit/tools entries: "
            f"only-sums={sorted(set(sums) - set(inv_tools))} "
            f"only-inventory={sorted(set(inv_tools) - set(sums))} "
            f"hash-diff={sorted(k for k in set(sums) & set(inv_tools) if sums[k] != inv_tools[k])}")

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


# mwan3 shipped default must be completely inert (audit N-10): every
# interface/rule section in the vendored default config disabled, so
# an unconfigured mwan3 cannot affect routing. Unparsed shapes fail
# closed. (On-device half: 99-zx279133-mwan3 uci-defaults.)
mwan_cfg = ROOT / "packages" / "mwan3" / "mwan3" / "files" / "etc" / "config" / "mwan3"
if not mwan_cfg.is_file():
    err("packages/mwan3/mwan3/files/etc/config/mwan3 missing")
else:
    section = None
    seen_sections = 0
    mwan_ifaces = set()
    for ln in mwan_cfg.read_text().splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"config\s+(\S+)(?:\s+'([^']*)')?$", s)
        if m:
            section = (m.group(1), m.group(2) or "")
            if section[0] in ("interface", "rule"):
                seen_sections += 1
            if section[0] == "interface":
                mwan_ifaces.add(section[1])
            continue
        m = re.match(r"(?:option|list)\s+(\S+)\s+'([^']*)'$", s)
        if not m or section is None:
            err(f"mwan3 default config: unparsed line: {ln!r}")
            continue
        if section[0] in ("interface", "rule") and m.group(1) == "enabled":
            if m.group(2) not in ("0", "false", "no", "off", "disabled"):
                err(
                    f"mwan3 default config: {section[0]} '{section[1]}' "
                    f"enabled={m.group(2)!r}, must ship disabled (audit N-10)"
                )
    if seen_sections == 0:
        err("mwan3 default config: no interface/rule sections parsed")
    # Carrier-generic dual-WAN (2026-12-24): shipped mwan3 interface
    # names must match the board WAN skeleton (94-zx279133-wan-skeleton:
    # wan/wan6 PON, wan2/wan26 lan1). Upstream's wanb/wanb6 matched no
    # interface on this board, so the shipped policies could never work
    # as-is for the optional dual-dial setup.
    missing = {"wan", "wan6", "wan2", "wan26"} - mwan_ifaces
    if missing:
        err(f"mwan3 default config: interfaces {sorted(mwan_ifaces)} "
            f"missing skeleton names {sorted(missing)}")

# Patch hunk line-count consistency (2026-12-23): a hand-edited patch
# whose @@ counts lag the body truncates silently at apply time (737
# pon.h lost its final #endif). Every hunk in the zte kernel patches
# must declare exactly the old/new body lines present; excess +/- body
# lines after a hunk and unparsed @@ lines fail closed, never skip.
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
patch_files = sorted((ROOT / "firmware" / "target" / "linux" / "zte").glob("patches-*/*.patch"))
if not patch_files:
    err("no zte kernel patches found under firmware/target/linux/zte/patches-*/")
for pf in patch_files:
    rel = pf.relative_to(ROOT).as_posix()
    plines = pf.read_text(errors="surrogateescape").splitlines()
    i = 0
    while i < len(plines):
        if not plines[i].startswith("@@"):
            i += 1
            continue
        m = HUNK.match(plines[i])
        if not m:
            err(f"{rel}:{i + 1}: unparsed hunk header: {plines[i]!r}")
            i += 1
            continue
        want_old = int(m.group(2)) if m.group(2) is not None else 1
        want_new = int(m.group(4)) if m.group(4) is not None else 1
        i += 1
        got_old = got_new = 0
        while i < len(plines) and (got_old < want_old or got_new < want_new):
            ln = plines[i]
            if ln.startswith("\\"):
                i += 1
                continue
            if ln.startswith("+"):
                got_new += 1
            elif ln.startswith("-"):
                got_old += 1
            elif ln.startswith(" ") or ln == "":
                got_old += 1
                got_new += 1
            else:
                break
            i += 1
        if got_old != want_old or got_new != want_new:
            err(
                f"{rel}: hunk @@ -{m.group(1)},{want_old} +{m.group(3)},{want_new} @@ "
                f"body old={got_old} new={got_new}"
            )
        if i < len(plines) and plines[i][:1] in "+-" and not plines[i].startswith(("+++", "---")):
            err(f"{rel}:{i + 1}: excess body line after hunk (declared counts truncate the patch): {plines[i][:60]!r}")

# Sysupgrade fail-closed discipline (offline-test F1-F6, 2026-12-23):
# the generic partition-name path must stay behind the layout gate,
# the single-slot writer must not regress to an eval producer string,
# and layout classification must not trust an unread offset or a
# hardcoded ubi0 volume enumeration. Counterexamples: each pattern
# below matches the pre-fix code and fails this gate.
_ss_platform = ROOT / "firmware/target/linux/zte/base-files/lib/upgrade/platform.sh"
_ss_layout = ROOT / "firmware/target/linux/zte/base-files/lib/functions/zte_layout.sh"
for _p, _needles, _banned in (
    (_ss_platform,
     ("zte_layout_gate || return 74", "unknown|shared-volumes",
      "zte_ss_config_state", "capacity unverifiable"),
     ('eval "$producer"', ". /lib/functions/zte_layout.sh 2>/dev/null && zte_layout_probe")),
    (_ss_layout,
     ("zte_ubi_dev_for_mtd", "*[!0-9a-f]*", "/proc/mtd prints size as %08x"),
     ('zte_ubi_volumes "ubi0"', "off=0")),
):
    if not _p.is_file():
        err(f"sysupgrade gate: {_p.relative_to(ROOT)} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"sysupgrade gate: {_p.name} lost fail-closed marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"sysupgrade gate: {_p.name} regressed to banned pattern {_b!r}")
if _ss_platform.is_file() and _ss_platform.read_text().count("zte_layout_gate || return 74") != 2:
    err("sysupgrade gate: layout gate must guard both check and do paths exactly")

# Upstream-patrol fixes (2026-12-24, fxfall#351/#526/#528, mwan3#39):
# Prism npu_offload must default off in every place the default lives
# (config, init.d fallback, prism-ctl fallback, LuCI form default) --
# one surviving '1' re-enables the management blackhole for configs
# missing the option. G7615AV5 DTS must keep thermal trips + cooling
# cells. sysupgrade conffiles list must stay mktemp-unique. mwan3
# stop_service must not exit the rc.common shell. Counterexamples: each
# banned pattern below is the pre-fix code.
_up_checks = (
    ("firmware/package/fxfall/luci-app-prism/root/etc/config/prism",
     ("option npu_offload '0'",), ("option npu_offload '1'",)),
    ("firmware/package/fxfall/luci-app-prism/root/etc/init.d/prism",
     ("config_get_bool npu_offload config npu_offload 0",),
     ("config_get_bool npu_offload config npu_offload 1",)),
    ("firmware/package/fxfall/luci-app-prism/root/usr/libexec/prism/prism-ctl",
     ('config_get CFG_NPU config npu_offload "0"',),
     ('config_get CFG_NPU config npu_offload "1"',)),
    ("firmware/package/fxfall/luci-app-prism/htdocs/luci-static/resources/view/prism/service.js",
     ("o.default = '0';",), ()),
    ("firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615av5.dts",
     ("#cooling-cells = <2>;", "temperature = <85000>;",
      "temperature = <100000>;", 'type = "critical";',
      "dt-bindings/thermal/thermal.h"), ()),
    ("firmware/package/base-files/files/sbin/sysupgrade",
     ("mktemp /tmp/sysupgrade.conffiles.XXXXXX",),
     ("export CONFFILES=/tmp/sysupgrade.conffiles\n",)),
    ("packages/mwan3/mwan3/files/etc/init.d/mwan3",
     ("service_running || return 0",), ("service_running || exit 0",)),
    # P2 cherry-pick (2026-12-24, ZWRT-Mod PR#6/#7 closed unmerged):
    # PON mgmt VLAN + OLT time default off in every place the default
    # lives; 798 security patch present with SRCU domain.
    ("firmware/package/zte/zte-pon-tools/files/pon.config",
     ("option mgmt_vlan 'off'", "option olt_time '0'"),
     ("option mgmt_vlan 'auto'", "option olt_time '1'")),
    ("firmware/package/zte/zte-pon-tools/files/98_zte-pon-mgmt-vlan",
     ("pon.main.mgmt_vlan='off'",), ("pon.main.mgmt_vlan='auto'",)),
    ("firmware/package/zte/zte-pon-tools/src/uci_cfg.c",
     ("out->mgmt_vlan = ZTE_MGMT_VLAN_OFF;", "out->olt_time = false;"),
     ("out->mgmt_vlan = ZTE_MGMT_VLAN_AUTO;", "out->olt_time = true;")),
    ("firmware/package/zte/zte-pon-tools/files/zte-pon-debug",
     ("pon.main.mgmt_vlan || echo off",), ("pon.main.mgmt_vlan || echo auto",)),
    ("firmware/package/zte/luci-app-zte-pon/root/usr/share/rpcd/ucode/luci.zte-pon",
     ("'olt_time') || '0'", "'mgmt_vlan') || 'off'"),
     ("'olt_time') || '1'", "'mgmt_vlan') || 'auto'")),
    # fwupdate A+B (2026-12-26, fxfall#597): automatic check off and
    # repo pinned to this repository in every place the default lives;
    # release image selection must stay board-model fail-closed.
    ("firmware/package/utils/fwupdate/files/fwupdate.config",
     ("option auto_check '0'", "option repo 'robertfly801/G7615AV5mwan'"),
     ("option auto_check '1'", "cnjn/immortalwrt")),
    ("firmware/package/utils/fwupdate/files/fwupdate.uc",
     ("const DEFAULT_REPO = 'robertfly801/G7615AV5mwan';",
      "index([ '1', 'yes', 'true', 'on', 'enabled' ], lc(s.auto_check || '')) >= 0",
      "fs.readfile('/tmp/sysinfo/board_name')",
      "if (!model)",
      "if (!parsed)",
      "function board_model()",
      "index(segs, model) < 0 || index(segs, 'sysupgrade') < 0",
      "if (length(found) != 1)"),
     ("cnjn/immortalwrt", "auto_check: s.auto_check != '0',")),
    ("firmware/package/utils/fwupdate/files/99-fwupdate-defaults",
     ('[ "$(uci -q get fwupdate.main.repo)" = "cnjn/immortalwrt" ] || exit 0',
      "uci -q set fwupdate.main.auto_check='0'",
      "uci -q set fwupdate.main.repo='robertfly801/G7615AV5mwan'"), ()),
    ("firmware/package/utils/fwupdate/files/fwupdate.init",
     ("config_get_bool auto_check main auto_check 0",),
     ("config_get_bool auto_check main auto_check 1",)),
    ("firmware/package/utils/luci-app-fwupdate/htdocs/luci-static/resources/view/system/fwupdate.js",
     ("o.default = '0';", "o.placeholder = 'robertfly801/G7615AV5mwan';"),
     ("o.default = '1';", "cnjn/immortalwrt")),
    ("firmware/target/linux/zte/patches-7.3/798-net-zx279133-security-and-concurrency-fixes.patch",
     ("zx279133_wifi_primary_srcu", "zfp_6in4_info_lock",
      "CAP_NET_ADMIN", "G7615AV5mwan cherry-pick note"),
     ("zx279133_np_reorder_diag_snap(struct",)),
)
for _rel, _needles, _banned in _up_checks:
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"upstream-patrol gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"upstream-patrol gate: {_rel} lost marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"upstream-patrol gate: {_rel} regressed to banned pattern {_b!r}")
_dts = ROOT / "firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615av5.dts"
if _dts.is_file() and _dts.read_text().count("#cooling-cells = <2>;") != 2:
    err("upstream-patrol gate: G7615AV5 DTS must set #cooling-cells on both CPUs exactly")

# Multi-model G7615V2 (2026-12-26): layout geometry, board profiles,
# cross-board mutual rejection markers, V2 DTS thermal. Counterexamples:
# literal 185 geometry for V2 (BBT invasion), AV5-only dispatch, and
# missing board gate each fail one assertion below.
_v2_checks = (
    ("firmware/target/linux/zte/base-files/lib/functions/zte_layout.sh",
     ('4700000:b800000) echo "bootweb-184"', '2700000:d800000) echo "shared-216"'), ()),
    ("firmware/target/linux/zte/base-files/lib/upgrade/platform.sh",
     ("bootweb-185|bootweb-184|legacy-217",
      "zte,g7615av5:bootweb-185", "zte,g7615v2:bootweb-184"), ()),
    ("firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615v2.dts",
     ("#cooling-cells = <2>;", "temperature = <85000>;",
      "temperature = <100000>;", 'type = "critical";',
      "dt-bindings/thermal/thermal.h",
      'label = "preplugin";', 'reg = <0x02700000 0x0d800000>;',
      'label = "bbt_reserved";',
      "gpios = <&gpio1 6 GPIO_ACTIVE_LOW>;",
      "gpios = <&gpio1 13 GPIO_ACTIVE_LOW>;",
      "gpios = <&gpio0 6 GPIO_ACTIVE_LOW>;"), ()),
    ("firmware/target/linux/zte/image/boards/community/zte_g7615v2.mk",
     ("SUPPORTED_DEVICES := zte,g7615v2 zte,zxhn-g7615v2",
      "zte-roompon", "luci-app-zte-roompon"), ("zte,g7615av5",)),
    ("bootweb-hardening/bootweb/board_g7615v2.h",
     ('"G7615V2 BootWeb"', '"zte_g7615v2"', "BOARD_VID\t\t77",
      "0x0b800000U", "1472U"), ('"G7615AV5 BootWeb"', "vid=104")),
    ("bootweb-hardening/bootweb/board_g7615av5.h",
     ('"G7615AV5 BootWeb"', '"zte_g7615av5"', "0x0b900000U", "1480U"),
     ('"G7615V2 BootWeb"', "vid=77")),
    ("bootweb-hardening/bootweb/board_g7615v2.h",
     ('BOARD_MIDDLE_NAME_ALT "preplugin"',), ()),
    ("bootweb-hardening/bootweb/fdt_patch.h",
     ("size == BW_UBI185_SIZE", "size == BW_DTS_SRC_UBI_SIZE"),
     ("size < BW_UBI185_SIZE",)),
    ("scripts/ci/check_product.py",
     ('"g7615v2": {"ubi_mib": 184', '"--board"'), ()),
    (".github/workflows/bootweb.yml",
     ("board: [g7615av5, g7615v2]", "variant: [native, uboot-hook]",
      "wrong-board"), ("include:",)),
    ("toolkit/tools/zte_boot.c",
     ('"zte,g7615v2",  "G7615V2 BootWeb"', "identify_board",
      '"dbus", "preplugin"'), ()),
)
for _rel, _needles, _banned in _v2_checks:
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"multi-model gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"multi-model gate: {_rel} lost marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"multi-model gate: {_rel} contains cross-board marker {_b!r}")
# fxfall/ZWRT PR #639 (open, telecom V2 vid=77 measured): front-panel
# LED/button mapping. Counterexamples: gpio1.12 still named pon, missing
# PWM PON lamp, or net_led default regressing to pon each fail below.
_pr639_checks = (
    ("firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615v2.dts",
     ('button-wps {', "gpios = <&gpio0 0 GPIO_ACTIVE_LOW>;",
      "linux,code = <KEY_WPS_BUTTON>;", 'button-rfkill {',
      "gpios = <&gpio1 14 GPIO_ACTIVE_LOW>;",
      "linux,code = <KEY_RFKILL>;", 'led-net {', 'function = "net";',
      'compatible = "pwm-leds";', "pwms = <&pwm 3 1000000 PWM_POLARITY_INVERTED>;",
      "max-brightness = <1>;"), ('function = "pon";\n\t		gpios',)),
    ("firmware/target/linux/zte/zx279133/config-7.3",
     ("CONFIG_LEDS_PWM=y",), ("# CONFIG_LEDS_PWM is not set",)),
    ("firmware/target/linux/zte/zx279133/base-files/etc/uci-defaults/99-zte-v2-net-led",
     ('"zte,g7615v2"', "pon.main.net_led='wan'"), ()),
    ("firmware/package/zte/zte-pon-tools/files/pon.config",
     (), ("option net_led 'wan'",)),
    ("firmware/package/zte/zte-pon-tools/src/main.c",
     ("net_mode_for_source", "network.interface.wan"), ()),
    ("firmware/package/network/config/wifi-scripts/files/etc/rc.wps/40-wps_ap",
     ("/etc/wps-led.sh on",), ()),
    ("firmware/package/network/config/wifi-scripts/files/etc/wps-led.sh",
     ("green:wps", "wps_credentials"), ()),
    ("firmware/target/linux/zte/zx279133/base-files/etc/uci-defaults/99-zte-leds-sync",
     ('add_netdev_led "wlan" "WIFI2G"',), ()),
)
for _rel, _needles, _banned in _pr639_checks:
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"pr639 gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"pr639 gate: {_rel} lost marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"pr639 gate: {_rel} regressed to banned pattern {_b!r}")

# fxfall/ZWRT PR #641 (open, closes #600): optional external OEM SRAM
# patch loading for RTL8221B-VB-CG. Mechanism only: no closed microcode
# blob may enter the tree (counterexample: a shipped .bin fails below).
_pr641_patch = ROOT / "firmware/target/linux/zte/patches-7.3/743-net-phy-realtek-rtl8221b-zte-external-firmware.patch"
if not _pr641_patch.is_file():
    err("pr641 gate: 743 patch missing")
else:
    _t = _pr641_patch.read_text()
    for _n in ("request_firmware_direct", "zte/rtl8221b-vb-cg-patch.bin",
               "RTL_8221B_VB_CG", "0x0018", "zte,zx279132", "zte,zx279133"):
        if _n not in _t:
            err(f"pr641 gate: 743 patch lost marker {_n!r}")
for _rel in ("firmware/target/linux/zte/tools/extract-rtl8221b-oem-patch.py",
             "firmware/docs/diagnostics/rtl8221b-oem-phy-firmware.md"):
    if not (ROOT / _rel).is_file():
        err(f"pr641 gate: {_rel} missing")
for _blob in ROOT.glob("firmware/**/rtl8221b-vb-cg-patch.bin"):
    err(f"pr641 gate: closed microcode blob must not ship: {_blob}")

_v2dts = ROOT / "firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615v2.dts"
if _v2dts.is_file() and _v2dts.read_text().count("#cooling-cells = <2>;") != 2:
    err("multi-model gate: G7615V2 DTS must set #cooling-cells on both CPUs exactly")


# fxfall/ZWRT #660 (PR #674 + 21bb959c1d): both G7615 boards must mux
# only PCIe PERST# pins p4-2/p4-4 via &pcie0 pinctrl; companions
# p4-3/p4-5 stay unclaimed. Counterexamples: dropping the pinctrl-0
# reference (pre-fix DTS) or widening pins back to the full dtsi group
# each fail below.
for _rel in ("firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615av5.dts",
             "firmware/target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7615v2.dts"):
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"pcie-pinctrl gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in ('pinctrl-0 = <&pcie0_pins &pcie1_pins>;',
               '&pcie0_pins {\n\tpins = "p4-2";',
               '&pcie1_pins {\n\tpins = "p4-4";'):
        if _n not in _t:
            err(f"pcie-pinctrl gate: {_rel} lost marker {_n!r}")
    for _b in ('pins = "p4-2", "p4-3"', 'pins = "p4-4", "p4-5"'):
        if _b in _t:
            err(f"pcie-pinctrl gate: {_rel} widened to full group {_b!r}")

# fxfall/ZWRT #716 + vhu231/ZWRT-G7615AV5 #39-1 (2026-12-30): IPTV
# apply/teardown must preserve non-candidate br-lan members (pon in
# transparent-bridge passthrough), and Prism rule sanitizing must not
# emit a DNS server tag absent from the rebuilt dns.servers.
# Counterexamples: the pre-fix files lack every marker below.
_iptv_ctl = ROOT / "firmware/package/zte/luci-app-zte-iptv/root/usr/sbin/zte-iptv-ctl"
if not _iptv_ctl.is_file():
    err("iptv-pon gate: zte-iptv-ctl missing")
else:
    _t = _iptv_ctl.read_text()
    for _n in ("Preserve existing non-candidate members verbatim",
               'new_list="$(add_unique_word "${new_list}" "${tok}")"'):
        if _n not in _t:
            err(f"iptv-pon gate: zte-iptv-ctl lost marker {_n!r}")
_prism_json = ROOT / "firmware/package/fxfall/luci-app-prism/root/usr/libexec/prism/prism-json.uc"
if not _prism_json.is_file():
    err("prism-dns-tag gate: prism-json.uc missing")
else:
    _t = _prism_json.read_text()
    for _n in ("!exists(valid_dns_tags, clean.server)",
               "clean.action == 'resolve'",
               "clean.server = direct_dns_tag;"):
        if _n not in _t:
            err(f"prism-dns-tag gate: prism-json.uc lost marker {_n!r}")

# Upstream patrol 2026-12-31 P1-P5 (fxfall/ZWRT #821/#777/#789/#747/#732):
# Prism .lan policy + follow-policy, sing-box PTR direct rule, BOSA
# calibration skip warning, dual-VLAN IGMP auto binding, churning log
# throttle. Counterexamples: the pre-fix files lack every marker below;
# each marker sits inside the construct it guards.
_p1p5_checks = (
    ("firmware/package/fxfall/luci-app-prism/root/usr/libexec/prism/prism-ctl",
     ("\n\tprintf '  direct-nameserver-follow-policy: true\\n'",
      "\n\t\tprintf '    \"+.lan\":\\n      - \"127.0.0.1#DIRECT\"\\n'"), ()),
    ("firmware/package/fxfall/luci-app-prism/root/usr/libexec/prism/prism-json.uc",
     ("{ query_type: [ 'PTR' ], server: direct_dns_tag }",), ()),
    ("firmware/package/zte/zte-pon-tools/files/zte-pond.init",
     ("warn_bosa_calibration_skipped() {",
      'logger -t zte-pond -p daemon.warn "BOSA auto_calibrate=$auto_cal: calibration skipped',
      '\n\t\twarn_bosa_calibration_skipped "$auto_cal"\n',
      # The bare call marker above cannot tell one-of-two call sites
      # deleted from both present; these context markers guard each
      # site (run_live_* then ensure_*) individually.
      '\n\t\twarn_bosa_calibration_skipped "$auto_cal"\n\t\treturn 0\n\tfi\n\tif ! cal_err=',
      '\n\t\twarn_bosa_calibration_skipped "$auto_cal"\n\t\treturn 0\n\tfi\n\n\tif [ ! -s "$CALIB_STATE" ]'), ()),
    ("firmware/package/zte/zte-iptv-msd/files/zte-iptv-msd.init",
     ("resolve_auto_igmp_dev() {",
      'igmp_dev="$(resolve_auto_igmp_dev "$mcast_dev" || true)"'), ()),
    ("firmware/package/zte/zte-pon-tools/src/epon_oam.c",
     ("(ctx->oam_churning_cnt % 256U) == 0U",), ()),
)
for _rel, _needles, _banned in _p1p5_checks:
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"p1p5 gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"p1p5 gate: {_rel} lost marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"p1p5 gate: {_rel} regressed to banned pattern {_b!r}")

# Upstream patrol 2027-01-01 Q1/Q2 (fxfall/ZWRT #885/#906): FTTR
# software-bridge hairpin decoupled (brport always 0, hardware follows
# the switch), 2.4G HE40 seed kept with dense-environment HE20 hint.
# Counterexamples: pre-fix files lack every marker; banned pattern is
# the coupled brport write.
_q1q2_checks = (
    ("firmware/package/zte/zte-fttrd/src/zte_fttrd.c",
     ('write_sysfs_str("/sys/class/net/fttr0/brport/hairpin_mode", "0\\n");',
      'device/fttr_hairpin",\n\t\t\tctx->cfg.hairpin'),
     ('brport/hairpin_mode",\n\t\t\tctx->cfg.hairpin',
      'brport/hairpin_mode", "1')),
    ("firmware/package/zte/zte-meshd/files/backends/fttr-omci.uc",
     ("readfile('/sys/class/net/fttr0/device/fttr_hairpin')",),
     ("brport/hairpin_mode",)),
    ("firmware/package/zte/luci-app-zte-fttr/htdocs/luci-static/resources/view/zte-fttr/provision.js",
     ("软件桥永不反射",), ()),
    ("firmware/target/linux/zte/zx279133/base-files/etc/hotplug.d/ieee80211/09-zte-mt76-mac",
     ("switch htmode to HE20 in LuCI wireless", "htmode=HE40"), ()),
    ("docs/WIRELESS-DEFAULTS.md",
     ("switch the 2.4G radio htmode to",), ()),
)
for _rel, _needles, _banned in _q1q2_checks:
    _p = ROOT / _rel
    if not _p.is_file():
        err(f"q1q2 gate: {_rel} missing")
        continue
    _t = _p.read_text()
    for _n in _needles:
        if _n not in _t:
            err(f"q1q2 gate: {_rel} lost marker {_n!r}")
    for _b in _banned:
        if _b in _t:
            err(f"q1q2 gate: {_rel} regressed to banned pattern {_b!r}")
    if _rel.endswith("zte_fttrd.c") and _t.count("brport/hairpin_mode") != 1:
        err("q1q2 gate: brport/hairpin_mode write count != 1")

for required in ("firmware", "toolkit", "packages/mwan3"):
    if not (ROOT / required).is_dir():
        err(f"missing component directory: {required} (run bootstrap-import)")

if errors:
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1)
print(f"gates OK: {len(workflows)} workflows, lockfile pins verified")
