#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
# -*- coding: utf-8 -*-
"""
board-profiled (G7615AV5/G7615V2) BootWeb Telnet installer.

Connects to OEM Telnet, positively identifies the board (model or
vid=104 AND the AV5 MTD layout signature; anything else refuses),
backs up critical OEM partitions (mandatory, no skip option),
pushes zx_bootweb_ctl + bootweb uImage with device-side SHA256
verification, installs BootWeb into middle, and reboots into the
recovery console.

The Telnet password is never defaulted or printed: pass --password
or set BOOTWEB_TELNET_PASSWORD. zx_recv is a bootstrap receiver
binary that must be supplied explicitly with --zx-recv; it is
injected over the Telnet shell and only size-checked, which is a
documented residual risk of the OEM Telnet path (prefer SSH/TTL
install where available).
"""

import argparse
import os
import re
import socket
import sys
import time
import hashlib
import urllib.request
import zlib

RECV_PORT = 39527
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

# OEM layout signatures: name -> size. Indices are discovered,
# never assumed (OEM and ZWRT number partitions differently).
# The residence partition name differs per board (middle/dbus);
# identity token + vid + residence name must all agree with the
# selected board, and the other board's markers refuse.
BOARDS = {
    "g7615av5": {"token": "G7615AV5", "vid": "vid=104",
                  "residence": ["middle", "middleware"], "foreign": ["G7615V2", "vid=77"]},
    "g7615v2": {"token": "G7615V2", "vid": "vid=77",
                 "residence": ["dbus", "preplugin"], "foreign": ["G7615AV5", "vid=104"]},
}
FOREIGN_MARKERS = ["G7611V2", "G7715", "F7610", "HX5", "vid=81", "vid=155"]


def detect_board_layout(evidence_txt: str, mtd_txt: str, board: str):
    """Return (backup_list, residence_idx) or raise. Fail-closed."""
    parts = {}
    for line in mtd_txt.splitlines():
        m = re.match(r'^mtd(\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]+)"',
                     line.strip())
        if m:
            parts[m.group(4)] = (int(m.group(1)), int(m.group(2), 16))
    spec = BOARDS[board]
    identity = (spec["token"] in evidence_txt) or (spec["vid"] in evidence_txt)
    foreign = any(mk in evidence_txt
                  for mk in FOREIGN_MARKERS + spec["foreign"])
    if not identity or foreign:
        raise RuntimeError(
            f"Not positively identified as {spec['token']} "
            f"(model/{spec['vid']}); refusing.")
    residence = next((r for r in spec["residence"] if r in parts), None)
    if residence is None:
        raise SystemExit(f"refusing: residence partition {spec['residence']} not found")
    layout = {"u-boot": 0x00300000, residence: 0x00600000,
              "kernel1": 0x03000000, "kernel2": 0x03000000}
    for name, size in layout.items():
        if parts.get(name, (None, None))[1] != size:
            raise RuntimeError(
                f"MTD layout mismatch: {name} expected size {size:#x}, "
                f"got {parts.get(name)}; refusing.\n{mtd_txt}")
    # OEM name forms seen on devices: "parameter tags" (space,
    # G7615V2 telecom P1T2 /proc/mtd) and underscore/hyphen forms.
    backup_names = ["u-boot", "others", "parameter tags",
                    "parameter_tags", "parameter-tags",
                    "wlan", "usercfg", residence]
    backup_list = []
    seen = set()
    for name in backup_names:
        if name in parts and name not in seen:
            # parameter_tags / parameter-tags are the same slot
            canonical = "parameter_tags" if "parameter" in name else name
            if canonical in seen:
                continue
            seen.add(canonical)
            backup_list.append((parts[name][0], name, parts[name][1]))
    required = {"u-boot", "others", "parameter_tags", "wlan", "usercfg", residence}
    if seen != required:
        raise RuntimeError(f"Missing backup partitions: {required - seen}; refusing.")
    return backup_list, (residence, parts[residence][0])


def check_residence_not_mounted(mounts_txt: str, residence) -> None:
    """Refuse while the residence partition is mounted.

    ctl raw-writes the residence partition; a live filesystem on it
    (G7615V2 telecom: dbus jffs2 rw on /usr/local/ct) can write back
    cached data over BootWeb. Never auto-umount or kill processes:
    the operator stops services and umounts first. Fail-closed on
    unparsable input: a running system never has empty /proc/mounts,
    so empty/truncated readback is a read failure, not "not mounted".
    Matches every source form the kernel emits for an MTD partition:
    /dev/mtdblock<N> (any /dev prefix), bare mtdblock<N>, and the
    jffs2 by-name form mtd:<name>."""
    name, idx = residence
    sources = {f"mtdblock{idx}", f"mtd:{name}"}
    parsed = 0
    for line in mounts_txt.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        parsed += 1
        if fields[0].rsplit("/", 1)[-1] in sources or fields[0] in sources:
            raise RuntimeError(
                f"Residence partition {name} (mtd{idx}) is mounted on "
                f"{fields[1]}; refusing. Stop its services and umount "
                "it first, then re-run the installer.")
    if parsed == 0:
        raise RuntimeError(
            "Empty/unparsable /proc/mounts; refusing without a "
            "residence mount check")


def board_ih_name(board="g7615av5") -> bytes:
    """BOOTWEB_IH_NAME from board_<board>.h (single source)."""
    import re
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, f"board_{board}.h"), encoding="utf-8") as f:
        m = re.search(r'#define\s+BOOTWEB_IH_NAME\s+"([^"]+)"', f.read())
    if not m:
        raise RuntimeError(f"BOOTWEB_IH_NAME not found in board_{board}.h")
    return m.group(1).encode()


def board_load_addr(board="g7615av5") -> int:
    """BOOTWEB_LOAD_ADDR from board_<board>.h (single source)."""
    import re
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, f"board_{board}.h"), encoding="utf-8") as f:
        m = re.search(r"#define\s+BOOTWEB_LOAD_ADDR\s+(0x[0-9a-fA-F]+)U?", f.read())
    if not m:
        raise RuntimeError(f"BOOTWEB_LOAD_ADDR not found in board_{board}.h")
    return int(m.group(1), 16)


ETH_VARIANT_MARKERS = {
    b"BOOTWEB_ETH_VARIANT=native": "native",
    b"BOOTWEB_ETH_VARIANT=uboot-hook": "uboot-hook",
}


def validate_uimage(data: bytes, board="g7615av5") -> str:
    """Local pre-check mirroring ctl/board.h: exact ih_name etc.

    Returns the eth variant from the embedded marker.  The marker
    is not a model check (ih_name is), but exactly one must be
    present so the operator cannot silently install the wrong
    candidate under a renamed file."""
    import struct
    if len(data) < 4096 or len(data) > 0x40000:
        raise RuntimeError(f"uImage size {len(data)} out of range")
    magic, hcrc, _ts, ih_size, load, entry, dcrc = struct.unpack(">7I", data[:28])
    if magic != 0x27051956:
        raise RuntimeError("Not a uImage")
    if 64 + ih_size != len(data):
        raise RuntimeError("uImage length field mismatch")
    want_addr = board_load_addr(board)
    if load != want_addr or entry != want_addr:
        raise RuntimeError(f"uImage load/entry not board.h BOOTWEB_LOAD_ADDR {want_addr:#x}")
    if data[28:32] != bytes([17, 22, 1, 0]):
        raise RuntimeError("uImage arch/type not ARM64 standalone")
    want_name = board_ih_name(board).ljust(32, b"\x00")
    if data[32:64] != want_name:
        raise RuntimeError(f"uImage ih_name is not exactly {board_ih_name(board)!r}")
    hdr = bytearray(data[:64])
    hdr[4:8] = b"\x00" * 4
    if zlib.crc32(bytes(hdr)) & 0xFFFFFFFF != hcrc:
        raise RuntimeError("uImage header CRC mismatch")
    if zlib.crc32(data[64:]) & 0xFFFFFFFF != dcrc:
        raise RuntimeError("uImage data CRC mismatch")
    bfound = [b for b in BOARDS if f"BOOTWEB_BOARD={b}".encode() in data]
    if bfound != [board]:
        raise RuntimeError(
            f"uImage board marker {bfound} != selected board {board}; "
            "refusing cross-board candidate")
    found = [name for marker, name in ETH_VARIANT_MARKERS.items()
             if marker in data]
    if len(found) != 1:
        raise RuntimeError(
            f"uImage eth variant marker count {len(found)} != 1 "
            f"(found {found}); refusing ambiguous candidate")
    return found[0]


class TelnetShell:
    def __init__(self, host: str, port: int, timeout: float = 8.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(0.25)
        self.buf = ""
        self._cmd_seq = 0

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _pump(self, wait_s: float = 0.2) -> None:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                raw = self.sock.recv(4096)
            except socket.timeout:
                break
            if not raw:
                break
            out = bytearray()
            i = 0
            n = len(raw)
            while i < n:
                b = raw[i]
                if b == IAC and i + 1 < n:
                    cmd = raw[i + 1]
                    if cmd in (DO, DONT, WILL, WONT) and i + 2 < n:
                        opt = raw[i + 2]
                        reply = WONT if cmd in (DO, DONT) else DONT
                        try:
                            self.sock.sendall(bytes([IAC, reply, opt]))
                        except OSError:
                            pass
                        i += 3
                        continue
                    if cmd == SB:
                        j = i + 2
                        while j + 1 < n and not (raw[j] == IAC and raw[j + 1] == SE):
                            j += 1
                        i = j + 2 if j + 1 < n else n
                        continue
                    i += 2
                    continue
                if b != 0:
                    out.append(b)
                i += 1
            if out:
                self.buf += out.decode("utf-8", "replace").replace("\r\n", "\n")

    def read_until(self, patterns, timeout: float = 8.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for idx, pat in enumerate(patterns):
                if pat in self.buf:
                    pos = self.buf.find(pat) + len(pat)
                    self.buf = self.buf[pos:]
                    return pat
            self._pump(0.15)
        raise TimeoutError(f"Timed out waiting for {patterns!r}; buffer={self.buf[-200:]!r}")

    def login(self, user: str, password: str) -> None:
        matched = self.read_until(["Login:", "login:", "# ", "$ "], timeout=10.0)
        if "ogin:" in matched:
            self.sock.sendall((user + "\n").encode())
            m2 = self.read_until(["Password:", "password:", "# ", "$ "], timeout=8.0)
            if "assword:" in m2:
                self.sock.sendall((password + "\n").encode())
                self.read_until(["# ", "$ "], timeout=8.0)
        self.sock.sendall(b"\n")
        time.sleep(0.2)
        self._pump(0.2)
        self.buf = ""

    def exec_cmd(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        self._cmd_seq += 1
        tag = f"__ZXBW_{self._cmd_seq}_{os.getpid()}__"
        beg = f"B{tag}"
        end = f"E{tag}:"
        # Split with empty quotes on shell side so terminal echo never matches beg/end
        line = f'echo B""{tag}; {cmd}; echo E""{tag}:$?\n'
        self.buf = ""
        self.sock.sendall(line.encode())

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if end in self.buf:
                b_idx = self.buf.find(beg)
                e_idx = self.buf.find(end, b_idx if b_idx >= 0 else 0)
                if b_idx >= 0 and e_idx > b_idx:
                    # Wait briefly for digits after ':'
                    after = self.buf[e_idx + len(end) :]
                    m = re.match(r"(\d+)", after)
                    if m:
                        body = self.buf[b_idx + len(beg) : e_idx].lstrip("\n")
                        self.buf = after[m.end() :]
                        self._pump(0.05)
                        return int(m.group(1)), body
            self._pump(0.1)
        raise TimeoutError(f"Command timeout ({timeout}s): {cmd}\nTail={self.buf[-300:]!r}")

    def write_raw(self, text: str) -> None:
        self.sock.sendall(text.encode())


def inject_zx_recv(tn: TelnetShell, zx_recv_bytes: bytes) -> None:
    rc, _ = tn.exec_cmd("rm -f /tmp/zx_recv /upgtempfile/zx_recv && : > /tmp/zx_recv", timeout=8.0)
    if rc != 0:
        raise RuntimeError("Failed creating /tmp/zx_recv")

    for off in range(0, len(zx_recv_bytes), 96):
        chunk = zx_recv_bytes[off : off + 96]
        parts = ["printf '"]
        for b in chunk:
            if b == 37:
                parts.append("%%")
            elif 32 <= b <= 126 and b not in (39, 92):
                parts.append(chr(b))
            else:
                parts.append(f"\\x{b:02x}")
        parts.append("' >> /tmp/zx_recv")
        rc, out = tn.exec_cmd("".join(parts), timeout=8.0)
        if rc != 0:
            raise RuntimeError(f"zx_recv chunk failed at off={off}: {out}")

    rc, out = tn.exec_cmd(
        f"chmod 755 /tmp/zx_recv && ls -l /tmp/zx_recv && "
        f"iptables -D INPUT -p tcp --dport {RECV_PORT} -j ACCEPT 2>/dev/null || true; "
        f"iptables -I INPUT -p tcp --dport {RECV_PORT} -j ACCEPT 2>/dev/null || true",
        timeout=8.0,
    )
    if rc != 0 or str(len(zx_recv_bytes)) not in out:
        raise RuntimeError(f"zx_recv size check failed: {out}")
    # Size alone does not prove the injected receiver is intact;
    # verify SHA256 on-device before trusting it with pushes.
    want_sha = hashlib.sha256(zx_recv_bytes).hexdigest()
    rc, out = tn.exec_cmd("sha256sum /tmp/zx_recv", timeout=15.0)
    got_sha = out.split()[0].lower() if out.split() else ""
    if rc != 0 or got_sha != want_sha:
        raise RuntimeError(
            f"zx_recv SHA256 verification failed (rc={rc}, "
            f"device={got_sha!r}, host={want_sha!r}); aborting")


def push_file(tn: TelnetShell, host: str, remote_name: str, data: bytes, remote_dir: str = "/tmp") -> None:
    crc_hex = f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"
    remote_path = f"{remote_dir}/{remote_name}"
    rc, out = tn.exec_cmd(
        f"killall zx_recv 2>/dev/null || true; "
        f"( /tmp/zx_recv {RECV_PORT} {remote_path} </dev/null >/dev/null 2>&1 & )",
        timeout=8.0,
    )
    if rc != 0:
        raise RuntimeError(f"Failed starting zx_recv for {remote_name}: {out}")

    sock = None
    for _ in range(30):
        try:
            sock = socket.create_connection((host, RECV_PORT), timeout=0.5)
            break
        except OSError:
            time.sleep(0.1)
    if sock is None:
        raise RuntimeError(f"Cannot connect to {host}:{RECV_PORT} for {remote_name}")

    sock.settimeout(30.0)
    sent = 0
    while sent < len(data):
        chunk = data[sent : sent + 65536]
        sock.sendall(chunk)
        sent += len(chunk)
    sock.shutdown(socket.SHUT_WR)

    reply = b""
    while True:
        buf = sock.recv(256)
        if not buf:
            break
        reply += buf
    sock.close()

    reply_s = reply.decode("ascii", "replace").strip()
    expect = f"{len(data)} {crc_hex}"
    if reply_s != expect:
        raise RuntimeError(f"CRC mismatch on {remote_name}: expected {expect!r}, got {reply_s!r}")
    # Device-side SHA256: CRC32 alone is not an integrity boundary.
    want_sha = hashlib.sha256(data).hexdigest()
    rc, out = tn.exec_cmd(f"sha256sum {remote_path}", timeout=15.0)
    got_sha = out.split()[0].lower() if out.split() else ""
    if rc != 0 or got_sha != want_sha:
        raise RuntimeError(
            f"SHA256 verification failed on {remote_name} "
            f"(rc={rc}, device={got_sha!r}, host={want_sha!r}); aborting before install")


def pull_mtd_partition(tn: TelnetShell, host: str, mtd_idx: int, out_path: str) -> bytes:
    # Restrict tcp-send to this host's IP: backup partitions include
    # identity data and must not go to the first LAN connector.
    import ipaddress
    peer_ip = str(ipaddress.IPv4Address(tn.sock.getsockname()[0]))
    rc, out = tn.exec_cmd(
        f"rm -f /tmp/send.out; killall zx_bootweb_ctl 2>/dev/null || true; "
        f"( /tmp/zx_bootweb_ctl tcp-send {RECV_PORT} /dev/mtd{mtd_idx} {peer_ip} >/tmp/send.out 2>&1 & )",
        timeout=8.0,
    )
    if rc != 0:
        raise RuntimeError(f"Failed starting tcp-send for /dev/mtd{mtd_idx}: {out}")

    sock = None
    for _ in range(30):
        try:
            sock = socket.create_connection((host, RECV_PORT), timeout=0.5)
            break
        except OSError:
            time.sleep(0.1)
    if sock is None:
        raise RuntimeError(f"Cannot connect to {host}:{RECV_PORT} to pull mtd{mtd_idx}")

    sock.settimeout(30.0)
    chunks = []
    while True:
        buf = sock.recv(65536)
        if not buf:
            break
        chunks.append(buf)
    sock.close()
    data = b"".join(chunks)

    # Wait briefly for device side to flush /tmp/send.out
    time.sleep(0.1)
    rc, s_out = tn.exec_cmd("cat /tmp/send.out", timeout=8.0)
    if rc != 0:
        raise RuntimeError(f"Failed reading send.out for mtd{mtd_idx}")
    crc_hex = f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"
    expect = f"{len(data)} {crc_hex}"
    if s_out.strip() != expect:
        raise RuntimeError(f"Backup CRC mismatch on mtd{mtd_idx}: device={s_out.strip()!r}, host={expect!r}")

    # Identity-bearing backup: owner-only permissions.
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return data


def wait_bootweb_up(host: str, timeout_s: float = 60.0) -> float:
    t0 = time.monotonic()
    time.sleep(8.0)
    deadline = t0 + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://{host}/", timeout=2.0) as resp:
                html = resp.read(8192).decode("utf-8", "replace")
                if "BootWeb" in html:
                    return time.monotonic() - t0
        except Exception:
            pass
        time.sleep(1.2)
    raise TimeoutError(f"BootWeb HTTP did not come up within {timeout_s}s")


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(
        description="Install BootWeb on G7615AV5/G7615V2 via OEM Telnet")
    ap.add_argument("--board", choices=sorted(BOARDS), default="g7615av5",
                    help="target board; device identity, residence "
                         "partition, ih_name and board marker must all "
                         "match (cross-board refuses)")
    ap.add_argument("--host", default="192.168.1.1")
    ap.add_argument("--port", type=int, default=23)
    ap.add_argument("--user", default="root")
    ap.add_argument("--password", default=None,
                    help="Telnet password (or set BOOTWEB_TELNET_PASSWORD); "
                         "never defaulted")
    ap.add_argument("--bootweb",
                    default=None,
                    help="BootWeb uImage; default uboothook (first in "
                         "the ETH-HOOK.md test order, minimal hardware "
                         "touch). Native variant must be chosen "
                         "explicitly. ih_name must match board.h "
                         "BOOTWEB_IH_NAME; variant is not a model check")
    ap.add_argument("--ctl", default=None,
                    help="zx_bootweb_ctl binary for the device (default per --board)")
    ap.add_argument("--zx-recv", required=True,
                    help="zx_recv bootstrap receiver binary (explicit, no default)")
    ap.add_argument("--backup-dir", default=os.path.join(here, "backups"))
    ap.add_argument("--no-reboot", action="store_true")
    args = ap.parse_args()
    if args.bootweb is None:
        args.bootweb = os.path.join(
            here, f"bootweb-{args.board}-uboothook.uImage")
    if args.ctl is None:
        args.ctl = os.path.join(here, "ctl", f"zx_bootweb_ctl-{args.board}")

    password = args.password or os.environ.get("BOOTWEB_TELNET_PASSWORD")
    if not password:
        print("ERROR: Telnet password required via --password or "
              "BOOTWEB_TELNET_PASSWORD (no default is provided).",
              file=sys.stderr)
        return 2
    for p in (args.bootweb, args.ctl, args.zx_recv):
        if not os.path.isfile(p):
            print(f"ERROR: missing required file: {p}", file=sys.stderr)
            return 1
    bw_data = open(args.bootweb, "rb").read()
    ctl_data = open(args.ctl, "rb").read()
    recv_data = open(args.zx_recv, "rb").read()
    try:
        bw_variant = validate_uimage(bw_data, args.board)
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    bw_name = os.path.basename(args.bootweb)
    print(f"[OK] Local uImage validated: eth variant={bw_variant}, "
          f"{len(bw_data)} B, "
          f"sha256={hashlib.sha256(bw_data).hexdigest()}")

    print(f"[1/5] Connecting OEM Telnet {args.host}:{args.port} ...")
    tn = TelnetShell(args.host, args.port)
    try:
        tn.login(args.user, password)
        rc, evidence = tn.exec_cmd(
            "uname -n 2>/dev/null; cat /proc/cmdline 2>/dev/null; "
            "cat /proc/device-tree/model 2>/dev/null; echo", timeout=8.0)
        if rc != 0:
            raise RuntimeError("Failed reading board identity")
        rc, mtd_txt = tn.exec_cmd("cat /proc/mtd", timeout=8.0)
        if rc != 0:
            raise RuntimeError(f"Failed reading /proc/mtd:\n{mtd_txt}")
        backup_list, residence = detect_board_layout(evidence, mtd_txt, args.board)
        rc, mounts_txt = tn.exec_cmd("cat /proc/mounts", timeout=8.0)
        if rc != 0:
            raise RuntimeError("Failed reading /proc/mounts; refusing "
                               "without residence mount check")
        check_residence_not_mounted(mounts_txt, residence)
        print(f"[OK] Positively identified {args.board} with matching MTD layout.")

        print(f"[2/5] Injecting zx_recv ({len(recv_data)} B) & pushing tools "
              "(SHA256 verified on device) ...")
        inject_zx_recv(tn, recv_data)
        push_file(tn, args.host, "zx_bootweb_ctl", ctl_data, remote_dir="/tmp")
        push_file(tn, args.host, bw_name, bw_data, remote_dir="/tmp")
        rc, out = tn.exec_cmd("chmod 755 /tmp/zx_bootweb_ctl", timeout=5.0)
        if rc != 0:
            raise RuntimeError(f"chmod zx_bootweb_ctl failed: {out}")

        # Mandatory backup: there is deliberately no skip option.
        os.makedirs(args.backup_dir, exist_ok=True)
        print(f"[3/5] Backing up critical OEM partitions to {args.backup_dir} ...")
        for idx, name, exp_size in backup_list:
            dst = os.path.join(args.backup_dir, f"mtd{idx}_{name}.bin")
            blob = pull_mtd_partition(tn, args.host, idx, dst)
            if len(blob) != exp_size:
                raise RuntimeError(
                    f"Backup mtd{idx} ({name}) size {len(blob)} != "
                    f"partition size {exp_size}; aborting before install")
            print(f"  [OK] mtd{idx} ({name}): {len(blob)} B, "
                  f"sha256={hashlib.sha256(blob).hexdigest()}")
            if name == "u-boot":
                code_part = blob[:0x280000]
                if code_part.count(0xFF) == len(code_part):
                    raise RuntimeError("u-boot backup looks erased; aborting")

        # Re-check immediately before the raw write: OEM services
        # may have re-mounted the residence during backup.
        rc, mounts_txt = tn.exec_cmd("cat /proc/mounts", timeout=8.0)
        if rc != 0:
            raise RuntimeError("Failed re-reading /proc/mounts; refusing")
        check_residence_not_mounted(mounts_txt, residence)

        print("[4/5] Installing BootWeb to residence partition and configuring env ...")
        rc, out = tn.exec_cmd(f"/tmp/zx_bootweb_ctl install /tmp/{bw_name}",
                              timeout=30.0)
        if rc != 0:
            raise RuntimeError(f"zx_bootweb_ctl install failed (rc={rc}):\n{out}")
        print(out.strip())

        rc, st_out = tn.exec_cmd("/tmp/zx_bootweb_ctl status", timeout=8.0)
        if rc != 0 or "boot_mode: bootweb" not in st_out or \
                not re.search(r"bootweb: installed \(mtd\d+\)", st_out):
            raise RuntimeError(f"Post-install status check failed:\n{st_out}")
        print("[OK] zx_bootweb_ctl status:\n" + st_out.strip())

        tn.exec_cmd(
            "rm -f /tmp/zx_recv /tmp/zx_bootweb_ctl "
            f"/tmp/{bw_name} /tmp/send.out; "
            f"iptables -D INPUT -p tcp --dport {RECV_PORT} -j ACCEPT "
            "2>/dev/null || true",
            timeout=8.0,
        )

        if args.no_reboot:
            print("[5/5] Installation complete (--no-reboot set).")
            return 0
        print("[5/5] Rebooting into BootWeb recovery console ...")
        tn.write_raw("sync; reboot\n")
        time.sleep(1.5)
    finally:
        tn.close()

    elapsed = wait_bootweb_up(args.host, timeout_s=60.0)
    print(f"[DONE] BootWeb Web Recovery is online at http://{args.host}/ "
          f"in {elapsed:.1f}s! Hold-button physical confirmation is "
          "required for destructive actions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
