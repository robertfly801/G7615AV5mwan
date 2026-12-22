#!/usr/bin/env python3
"""
ZTE ZXHN G7615AV5 Full MTD Partition Backup Tool
- Connects via Telnet (auto-opens via zteOnu.exe V3, with root/Zte521 fallback)
- Primary transfer: Outbound TCP pull via zx_recv + zx_bootweb_ctl tcp-send
  (PC connects outbound to ONU 192.168.1.1:18089/18090 — 100% immune to Windows
  Firewall inbound blocks, with both CRC32 and SHA-256 verification!)
- Fallback transfer: Embedded TFTP server (--use-tftp or automatic fallback)
- Dumps all non-overlapping MTD partitions (mtd1..mtd11) with SHA-256 verification
- Extracts U-Boot environment from mtd1 @ 0x280000 for inspection
"""

import argparse
import base64
import hashlib
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from datetime import datetime
from pathlib import Path

# Repository root (parent of scripts/): default tool/backup paths are resolved relative to it,
# so the toolkit works wherever the user extracted/cloned it.
REPO_ROOT = Path(__file__).resolve().parent.parent

ZX_RECV_PORT = 18089
ZX_SEND_PORT = 18090


class SimpleTFTPServer:
    """Minimal RFC 1350 + RFC 2348 (blksize) TFTP server supporting WRQ (upload from ONU) and RRQ (download to ONU)."""

    def __init__(self, bind_ip: str, root_dir: Path, port: int = 0):
        self.bind_ip = bind_ip
        self.root_dir = Path(root_dir)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_ip, port))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = None
        self.last_error = None

    def start(self):
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self.sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 4:
                continue
            opcode = struct.unpack("!H", data[:2])[0]
            parts = data[2:].split(b"\x00")
            filename = parts[0].decode("utf-8", errors="replace")
            opts = {}
            idx = 2
            while idx + 1 < len(parts) and parts[idx]:
                opts[parts[idx].decode("ascii", errors="ignore").lower()] = parts[idx + 1].decode("ascii", errors="ignore")
                idx += 2

            if opcode == 2:  # WRQ (client uploading to server)
                threading.Thread(
                    target=self._handle_wrq,
                    args=(addr, filename, opts),
                    daemon=True,
                ).start()
            elif opcode == 1:  # RRQ (client downloading from server)
                threading.Thread(
                    target=self._handle_rrq,
                    args=(addr, filename, opts),
                    daemon=True,
                ).start()

    def _handle_wrq(self, addr, filename, opts):
        safe_name = os.path.basename(filename)
        out_path = self.root_dir / safe_name
        blksize = min(int(opts.get("blksize", 512)), 1468) if "blksize" in opts else 512
        tsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tsock.bind((self.bind_ip, 0))
        tsock.settimeout(10.0)
        try:
            if "blksize" in opts:
                oack = struct.pack("!H", 6) + b"blksize\x00" + str(blksize).encode() + b"\x00"
                tsock.sendto(oack, addr)
            else:
                tsock.sendto(struct.pack("!HH", 4, 0), addr)

            expected_block = 1
            with open(out_path, "wb") as f:
                while True:
                    pkt, paddr = tsock.recvfrom(blksize + 16)
                    if len(pkt) < 4:
                        continue
                    op, blk = struct.unpack("!HH", pkt[:4])
                    if op == 3:  # DATA
                        if blk == (expected_block & 0xFFFF):
                            payload = pkt[4:]
                            f.write(payload)
                            tsock.sendto(struct.pack("!HH", 4, blk), paddr)
                            expected_block += 1
                            if len(payload) < blksize:
                                break
                        elif blk == ((expected_block - 1) & 0xFFFF):
                            tsock.sendto(struct.pack("!HH", 4, blk), paddr)
                    elif op == 5:  # ERROR
                        self.last_error = pkt[4:].decode("utf-8", errors="replace")
                        break
        except Exception as e:
            self.last_error = f"WRQ {safe_name}: {e}"
        finally:
            tsock.close()

    def _handle_rrq(self, addr, filename, opts):
        safe_name = os.path.basename(filename)
        in_path = self.root_dir / safe_name
        blksize = min(int(opts.get("blksize", 512)), 1468) if "blksize" in opts else 512
        tsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tsock.bind((self.bind_ip, 0))
        tsock.settimeout(10.0)
        try:
            if not in_path.is_file():
                err = struct.pack("!HH", 5, 1) + b"File not found\x00"
                tsock.sendto(err, addr)
                return
            if "blksize" in opts:
                oack = struct.pack("!H", 6) + b"blksize\x00" + str(blksize).encode() + b"\x00"
                tsock.sendto(oack, addr)
                pkt, _ = tsock.recvfrom(512)
                op, blk = struct.unpack("!HH", pkt[:4])
                if op != 4 or blk != 0:
                    return
            block = 1
            with open(in_path, "rb") as f:
                while True:
                    chunk = f.read(blksize)
                    pkt = struct.pack("!HH", 3, block & 0xFFFF) + chunk
                    for _ in range(5):
                        tsock.sendto(pkt, addr)
                        try:
                            ack, _ = tsock.recvfrom(512)
                            op, ablk = struct.unpack("!HH", ack[:4])
                            if op == 4 and ablk == (block & 0xFFFF):
                                break
                        except socket.timeout:
                            continue
                    else:
                        raise TimeoutError("ACK timeout")
                    block += 1
                    if len(chunk) < blksize:
                        break
        except Exception as e:
            self.last_error = f"RRQ {safe_name}: {e}"
        finally:
            tsock.close()


class TelnetClient:
    def __init__(self, host: str, port: int = 23, timeout: float = 10.0, bind_ip: str = ""):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        if bind_ip:
            self.sock.bind((bind_ip, 0))
        self.sock.connect((host, port))
        self.sock.settimeout(1.0)

    def _strip_iac(self, raw: bytes) -> bytes:
        out = bytearray()
        i = 0
        n = len(raw)
        while i < n:
            if raw[i] == 255 and i + 2 < n:
                cmd, opt = raw[i + 1], raw[i + 2]
                if cmd in (251, 252):
                    self.sock.sendall(bytes([255, 254, opt]))
                elif cmd in (253, 254):
                    self.sock.sendall(bytes([255, 252, opt]))
                i += 3
            else:
                if raw[i] != 0:
                    out.append(raw[i])
                i += 1
        return bytes(out)

    def _read_until(self, patterns, timeout: float = 10.0) -> str:
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                buf += self._strip_iac(chunk)
                text = buf.decode("utf-8", errors="replace")
                for p in patterns:
                    if p in text:
                        return text
            except socket.timeout:
                text = buf.decode("utf-8", errors="replace")
                for p in patterns:
                    if p in text:
                        return text
        return buf.decode("utf-8", errors="replace")

    def login(self, user: str, password: str):
        out = self._read_until(["Login:", "login:", "# "], timeout=8.0)
        if "Login:" in out or "login:" in out:
            self.sock.sendall((user + "\n").encode())
            out += self._read_until(["Password:", "password:"], timeout=5.0)
            self.sock.sendall((password + "\n").encode())
            out += self._read_until(["# ", "$ ", "Login incorrect"], timeout=8.0)
        if "Login incorrect" in out or ("# " not in out and "$ " not in out):
            raise RuntimeError(f"Telnet login failed. Output:\n{out}")

    def cmd_rc(self, command: str, timeout: float = 120.0):
        marker = f"__DONE_{int(time.time() * 1000)}_{os.getpid()}__"
        beg = f"__BEG_{int(time.time() * 1000)}__"
        self.sock.sendall(f"echo {beg}; {command}; echo {marker}:$?\n".encode())
        buf = b""
        done_re = re.compile(rf"{re.escape(marker)}:(\d+)")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(8192)
                if not chunk:
                    break
                buf += self._strip_iac(chunk)
                text = buf.decode("utf-8", errors="replace")
                if done_re.search(text):
                    break
            except socket.timeout:
                continue
        text = buf.decode("utf-8", errors="replace")
        m = done_re.search(text)
        rc = int(m.group(1)) if m else -1
        if m:
            text = text[: m.start()]
        # Slice after echoed beg line
        beg_lines = []
        started = False
        for line in text.splitlines():
            clean = line.replace("\r", "")
            if not started:
                if clean.strip() == beg:
                    started = True
                continue
            beg_lines.append(clean)
        if not started:
            beg_lines = [l.replace("\r", "") for l in text.splitlines()]
        return "\n".join(beg_lines).strip(), rc

    def cmd(self, command: str, timeout: float = 120.0) -> str:
        out, _ = self.cmd_rc(command, timeout=timeout)
        return out

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def crc32_hex(data: bytes) -> str:
    return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"


def connect_outbound_tcp(host: str, port: int, timeout: float = 3.0, bind_ip: str = "") -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if bind_ip:
        s.bind((bind_ip, 0))
    s.connect((host, port))
    return s


def inject_zx_recv(tc: TelnetClient, recv_b64_path: Path, ports=(ZX_RECV_PORT, ZX_SEND_PORT)) -> None:
    """Inject tiny 2 KiB static ARM64 zx_recv over Telnet printf (no TFTP or inbound ports needed)."""
    raw = base64.b64decode(recv_b64_path.read_text(encoding="ascii").strip())
    want_sha = hashlib.sha256(raw).hexdigest()
    chk = tc.cmd("sha256sum /tmp/zx_recv 2>/dev/null || true", timeout=10.0)
    if want_sha not in chk.lower():
        tc.cmd("rm -f /tmp/zx_recv /upgtempfile/zx_recv && : > /tmp/zx_recv", timeout=10.0)
        for off in range(0, len(raw), 96):
            chunk = raw[off : off + 96]
            parts = ["printf '"]
            for b in chunk:
                if b == 37:  # '%'
                    parts.append("%%")
                elif 32 <= b <= 126 and b not in (39, 92):  # printable ASCII except ' and \
                    parts.append(chr(b))
                else:
                    parts.append(f"\\x{b:02x}")
            parts.append("' >> /tmp/zx_recv")
            _, rc = tc.cmd_rc("".join(parts), timeout=15.0)
            if rc != 0:
                raise RuntimeError("Failed to inject /tmp/zx_recv over Telnet printf")
        v_out = tc.cmd("chmod 755 /tmp/zx_recv && sha256sum /tmp/zx_recv", timeout=10.0)
        if want_sha not in v_out.lower():
            raise RuntimeError(f"/tmp/zx_recv SHA-256 mismatch after injection:\n{v_out}")

    ipt_cmds = " ; ".join(
        f"iptables -C INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport {p} -j ACCEPT 2>/dev/null || true"
        for p in ports
    )
    tc.cmd(ipt_cmds, timeout=10.0)


def push_file_outbound(
    tc: TelnetClient,
    host_ip: str,
    remote_name: str,
    data: bytes,
    recv_port: int = ZX_RECV_PORT,
    bind_ip: str = "",
) -> None:
    """Push bytes outbound from PC -> ONU:/tmp/<remote_name> via zx_recv with CRC32 + SHA-256 verification."""
    crc = crc32_hex(data)
    sha = hashlib.sha256(data).hexdigest()
    tc.cmd(
        f"killall zx_recv 2>/dev/null || true; rm -f /tmp/{remote_name}; "
        f"( /tmp/zx_recv {recv_port} /tmp/{remote_name} </dev/null >/dev/null 2>&1 & )",
        timeout=10.0,
    )
    sock = None
    for _ in range(30):
        try:
            sock = connect_outbound_tcp(host_ip, recv_port, timeout=0.5, bind_ip=bind_ip)
            break
        except OSError:
            time.sleep(0.1)
    if sock is None:
        raise RuntimeError(f"Could not connect outbound to ONU receiver {host_ip}:{recv_port}")

    sock.settimeout(60.0)
    try:
        mv = memoryview(data)
        off = 0
        while off < len(data):
            end = min(off + 65536, len(data))
            sock.sendall(mv[off:end])
            off = end
        sock.shutdown(socket.SHUT_WR)
        reply_chunks = []
        while True:
            b = sock.recv(1024)
            if not b:
                break
            reply_chunks.append(b)
        reply = b"".join(reply_chunks).decode("ascii", errors="replace").strip()
    finally:
        sock.close()

    expected_reply = f"{len(data)} {crc}"
    if reply != expected_reply:
        raise RuntimeError(f"Outbound push CRC32 mismatch for {remote_name}: expected '{expected_reply}', got '{reply}'")

    sha_out = tc.cmd(f"sha256sum /tmp/{remote_name}", timeout=30.0)
    if sha not in sha_out.lower():
        raise RuntimeError(f"Outbound push SHA-256 mismatch for {remote_name}: expected {sha}, got:\n{sha_out}")


def pull_file_outbound(
    tc: TelnetClient,
    host_ip: str,
    remote_path: str,
    expected_len: int,
    send_port: int = ZX_SEND_PORT,
    bind_ip: str = "",
) -> bytes:
    """Pull file outbound from ONU:<remote_path> -> PC via zx_bootweb_ctl tcp-send (zero inbound ports!)."""
    tc.cmd(
        f"( /tmp/zx_bootweb_ctl tcp-send {send_port} {remote_path} </dev/null >/tmp/zx_send.out 2>&1 & )",
        timeout=10.0,
    )
    sock = None
    for _ in range(35):
        try:
            sock = connect_outbound_tcp(host_ip, send_port, timeout=0.5, bind_ip=bind_ip)
            break
        except OSError:
            time.sleep(0.1)
    if sock is None:
        raise RuntimeError(f"Could not connect outbound to ONU sender {host_ip}:{send_port}")

    sock.settimeout(120.0)
    chunks = []
    got = 0
    try:
        while True:
            b = sock.recv(131072)
            if not b:
                break
            chunks.append(b)
            got += len(b)
    finally:
        sock.close()

    data = b"".join(chunks)
    if got != expected_len:
        raise RuntimeError(f"Outbound pull size mismatch for {remote_path}: expected {expected_len}, got {got}")

    crc = crc32_hex(data)
    send_meta = tc.cmd("cat /tmp/zx_send.out 2>/dev/null; rm -f /tmp/zx_send.out", timeout=10.0)
    if f"{expected_len} {crc}" not in send_meta.lower():
        raise RuntimeError(
            f"Outbound pull CRC32 mismatch for {remote_path}: expected '{expected_len} {crc}', remote said '{send_meta}'"
        )
    return data


def get_local_ip_for(target_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_ip, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def open_telnet_via_zteonu(zteonu_path: Path, ip: str, http_port: int, web_user: str, web_pass: str):
    print(f"[*] Running {zteonu_path.name} to open temporary factory Telnet on {ip}:{http_port}...")
    try:
        proc = subprocess.run(
            [str(zteonu_path), "-i", ip, "--port", str(http_port), "-u", web_user, "-p", web_pass],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = proc.stdout + "\n" + proc.stderr
        m = re.search(r"temp user:\s*(\S+),\s*pass:\s*(\S+)", out)
        if m:
            user, pwd = m.group(1), m.group(2)
            print(f"[+] Telnet opened: user={user} (password not printed, S-15)")
            return user, pwd
    except Exception as e:
        out = str(e)

    # Automatic fallback: probe standard ZTE permanent Telnet credentials (root / Zte521)
    print("[*] zteOnu webFac did not return temp credentials; probing existing Telnet (root / Zte521) on port 23...")
    try:
        probe = TelnetClient(ip, 23, timeout=4.0)
        probe.login("root", "Zte521")
        probe.close()
        print("[+] Connected via existing Telnet credentials (root / Zte521)!")
        return "root", "Zte521"
    except Exception:
        raise RuntimeError(f"zteOnu failed to obtain temp telnet credentials (and root/Zte521 port 23 login failed):\n{out}")


def make_private_dir(path: Path) -> Path:
    """Create a backup directory readable only by the current user (S-15).

    Full MTD backups contain sensitive partitions (usercfg etc.), so the
    directory is 0700 and callers run with umask 077 for the files inside.
    On Windows chmod is best-effort; the ACL of the parent still applies.
    """
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_uboot_env(uboot_bin: Path, offset: int = 0x280000, size: int = 0x20000):
    data = uboot_bin.read_bytes()
    if len(data) < offset + 8:
        return None, "u-boot binary smaller than env offset"
    env_block = data[offset : offset + size]
    stored_crc = struct.unpack("<I", env_block[:4])[0]
    body = env_block[4:]
    calc_crc = zlib.crc32(body) & 0xFFFFFFFF
    matched_size = None
    for cand in (0x20000, 0x10000, 0x4000, 0x2000, 0x1000):
        if offset + cand <= len(data):
            c = zlib.crc32(data[offset + 4 : offset + cand]) & 0xFFFFFFFF
            if c == stored_crc:
                matched_size = cand
                break
    end_idx = body.find(b"\x00\x00")
    raw_vars = body[:end_idx] if end_idx != -1 else body[:4096]
    vars_list = [v.decode("ascii", errors="replace") for v in raw_vars.split(b"\x00") if v]
    info = {
        "offset": hex(offset),
        "stored_crc32": f"0x{stored_crc:08x}",
        "matched_env_size": hex(matched_size) if matched_size else f"NO_MATCH (0x20000 calc=0x{calc_crc:08x})",
        "vars": vars_list,
    }
    return info, None


def main():
    parser = argparse.ArgumentParser(description="G7615AV5 Full MTD Backup Tool")
    parser.add_argument("--ip", default="192.168.1.1", help="ONU IP address")
    parser.add_argument("--http-port", type=int, default=80, help="ONU webFac HTTP port (80 for CMCC G7615AV5)")
    parser.add_argument("--web-user", default="CMCCAdmin", help="Web super admin username")
    parser.add_argument("--web-pass", default="aDm8H%MdA", help="Web super admin password")
    parser.add_argument("--telnet-user", default="", help="Existing Telnet username (skip zteOnu if set)")
    parser.add_argument("--telnet-pass", default="",
                        help="Existing Telnet password (visible in process list; prefer --telnet-pass-stdin)")
    parser.add_argument("--telnet-pass-stdin", action="store_true",
                        help="Read the Telnet password from the first line of stdin (S-15)")
    parser.add_argument("--zteonu", default=str(REPO_ROOT / "tools" / "zteOnu.exe"), help="Path to zteOnu.exe")
    parser.add_argument("--out-root", default=str(REPO_ROOT / "backups"), help="Backup root directory")
    parser.add_argument("--bind-ip", default="", help="Local source IP to bind (auto-detected if omitted)")
    parser.add_argument("--tftp-port", type=int, default=6969, help="Local TFTP UDP port (used only if --use-tftp)")
    parser.add_argument("--use-tftp", action="store_true", help="Force legacy inbound UDP TFTP instead of outbound TCP")
    args = parser.parse_args()
    os.umask(0o077)  # backup files are private by default (S-15)

    t_user, t_pass = args.telnet_user, args.telnet_pass
    if args.telnet_pass_stdin:
        t_pass = sys.stdin.readline().rstrip("\r\n")
    if not t_user:
        t_user, t_pass = open_telnet_via_zteonu(
            Path(args.zteonu), args.ip, args.http_port, args.web_user, args.web_pass
        )

    local_ip = args.bind_ip or get_local_ip_for(args.ip)
    print(f"[*] Local IP routing to {args.ip}: {local_ip}")

    tc = TelnetClient(args.ip, bind_ip=local_ip)
    tc.login(t_user, t_pass)
    print("[+] Telnet login successful.")

    proc_mtd = tc.cmd("cat /proc/mtd")
    proc_cmdline = tc.cmd("cat /proc/cmdline")
    uname_out = tc.cmd("uname -a")
    ver_out = tc.cmd("upgradetest getver 2>/dev/null || true")
    setmac_out = tc.cmd("setmac show 2>/dev/null || true")

    sn_hex = re.search(r"SN\[ID:\s*512\]\s+is set to\s+([0-9a-fA-F ]+)", setmac_out)
    sn_str = "UNKNOWN_SN"
    if sn_hex:
        try:
            sn_str = bytes.fromhex(sn_hex.group(1).strip()).decode("ascii", errors="ignore").strip("\x00")
        except Exception:
            pass
    mac_hex = re.search(r"MAC1\[ID:\s*256\]\s+is set to\s+([0-9a-fA-F ]+)", setmac_out)
    mac_str = "UNKNOWN_MAC"
    if mac_hex:
        mac_str = mac_hex.group(1).strip().replace(" ", "").upper()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = make_private_dir(
        Path(args.out_root) / f"G7615AV5_{sn_str}_{mac_str}_{ts}")
    print("[!] Backup contains sensitive partitions; keep it private (0700).")
    print(f"[+] Backup directory: {backup_dir}")

    (backup_dir / "proc_mtd.txt").write_text(proc_mtd + "\n", encoding="utf-8")
    (backup_dir / "proc_cmdline.txt").write_text(proc_cmdline + "\n", encoding="utf-8")
    (backup_dir / "setmac_show.txt").write_text(setmac_out + "\n", encoding="utf-8")
    (backup_dir / "device_info.txt").write_text(
        f"SN: {sn_str}\nMAC1: {mac_str}\nuname: {uname_out}\n{ver_out}\n",
        encoding="utf-8",
    )

    mtds = []
    for line in proc_mtd.splitlines():
        m = re.match(r"^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+\"([^\"]+)\"", line.strip())
        if m:
            dev, size_hex, erase_hex, name = m.group(1), m.group(2), m.group(3), m.group(4)
            mtds.append((dev, int(size_hex, 16), int(erase_hex, 16), name))

    targets = [x for x in mtds if x[0] != "mtd0" and x[3] not in ("rootfs1", "rootfs2")]
    print(f"[*] Partitions to back up ({len(targets)}): " + ", ".join(f"{d}({n})" for d, _, _, n in targets))

    recv_b64 = REPO_ROOT / "tools" / "zx_recv.b64"
    ctl_bin = REPO_ROOT / "tools" / "zx_bootweb_ctl"
    use_outbound_tcp = (not args.use_tftp) and recv_b64.is_file() and ctl_bin.is_file()
    tftp = None

    if use_outbound_tcp:
        try:
            print("[*] Initializing firewall-free outbound TCP channel (zx_recv + zx_bootweb_ctl)...")
            inject_zx_recv(tc, recv_b64)
            push_file_outbound(tc, args.ip, "zx_bootweb_ctl", ctl_bin.read_bytes(), bind_ip=local_ip)
            tc.cmd("chmod 755 /tmp/zx_bootweb_ctl", timeout=10.0)
            print("[+] Outbound TCP transfer channel ready (no Windows Firewall inbound ports needed).")
        except Exception as e:
            print(f"[!] Outbound TCP init failed ({e}); falling back to embedded TFTP server...")
            use_outbound_tcp = False

    if not use_outbound_tcp:
        tftp = SimpleTFTPServer(local_ip, backup_dir, port=args.tftp_port)
        tftp.start()
        print(f"[*] Embedded TFTP server listening on {local_ip}:{tftp.port}")

    CHUNK_BYTES = 16 * 1024 * 1024  # 16 MiB chunks so low-free /tmp never runs out of space
    BLK_SIZE = 131072
    CHUNK_BLKS = CHUNK_BYTES // BLK_SIZE

    sha_records = []
    try:
        for dev, size, erasesize, name in targets:
            safe_part = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
            fname = f"{dev}_{safe_part}.bin"
            local_file = backup_dir / fname
            print(f"\n[*] Dumping /dev/{dev} ({name}, {size // 1024 // 1024} MiB)...")
            t0 = time.time()

            total_blks = size // BLK_SIZE
            with open(local_file, "wb") as out_f:
                blk_off = 0
                part_idx = 0
                while blk_off < total_blks:
                    cnt = min(CHUNK_BLKS, total_blks - blk_off)
                    expected_chunk = cnt * BLK_SIZE
                    dd_cmd = (
                        f"rm -f /tmp/part.bin && dd if=/dev/{dev} of=/tmp/part.bin bs={BLK_SIZE} skip={blk_off} count={cnt} 2>&1 "
                        f"&& sha256sum /tmp/part.bin"
                    )
                    dump_out = tc.cmd(dd_cmd, timeout=180.0)
                    m_sha = re.search(r"([0-9a-fA-F]{64})\s+/tmp/part\.bin", dump_out)
                    if not m_sha:
                        raise RuntimeError(f"Failed to dump/hash chunk {part_idx} of /dev/{dev}:\n{dump_out}")
                    remote_chunk_sha = m_sha.group(1).lower()

                    mode_tag = "TCP" if use_outbound_tcp else "TFTP"
                    if total_blks <= CHUNK_BLKS:
                        print(f"    Transferring {fname} via {mode_tag}...")
                    else:
                        print(f"    Transferring {fname} chunk {part_idx + 1} ({expected_chunk // 1024 // 1024} MiB) via {mode_tag}...")

                    if use_outbound_tcp:
                        chunk_bytes = pull_file_outbound(tc, args.ip, "/tmp/part.bin", expected_chunk, bind_ip=local_ip)
                        tc.cmd("rm -f /tmp/part.bin", timeout=15.0)
                        local_chunk_sha = hashlib.sha256(chunk_bytes).hexdigest()
                        if local_chunk_sha != remote_chunk_sha:
                            raise RuntimeError(
                                f"Chunk {part_idx} SHA-256 mismatch for {fname}: "
                                f"remote={remote_chunk_sha}, local={local_chunk_sha}"
                            )
                        out_f.write(chunk_bytes)
                    else:
                        rx_name = f"{fname}.rx{part_idx}"
                        rx_path = backup_dir / rx_name
                        tftp_out = tc.cmd(
                            f"tftp -p -l /tmp/part.bin -r {rx_name} {local_ip} {tftp.port}; rm -f /tmp/part.bin",
                            timeout=300.0,
                        )
                        for _ in range(30):
                            if rx_path.exists() and rx_path.stat().st_size == expected_chunk:
                                break
                            time.sleep(0.1)
                        if not rx_path.exists() or rx_path.stat().st_size != expected_chunk:
                            raise RuntimeError(
                                f"Chunk {part_idx} transfer failed for {fname} "
                                f"(expected {expected_chunk}, got {rx_path.stat().st_size if rx_path.exists() else 'missing'}). "
                                f"tftp_out={tftp_out}, err={tftp.last_error}"
                            )
                        local_chunk_sha = sha256_file(rx_path)
                        if local_chunk_sha != remote_chunk_sha:
                            raise RuntimeError(
                                f"Chunk {part_idx} SHA-256 mismatch for {fname}: "
                                f"remote={remote_chunk_sha}, local={local_chunk_sha}"
                            )
                        out_f.write(rx_path.read_bytes())
                        rx_path.unlink(missing_ok=True)

                    blk_off += cnt
                    part_idx += 1

            actual_size = local_file.stat().st_size
            if actual_size != size:
                raise RuntimeError(f"Size mismatch for {fname}: expected {size}, got {actual_size}")

            local_sha = sha256_file(local_file)
            dt = time.time() - t0
            speed = (size / (1024 * 1024)) / max(dt, 0.01)
            print(f"    [OK] {fname} ({size} bytes, {dt:.1f}s, {speed:.2f} MiB/s) sha256={local_sha[:16]}...")
            sha_records.append(f"{local_sha}  {fname}")

        (backup_dir / "SHA256SUMS.txt").write_text("\n".join(sha_records) + "\n", encoding="utf-8")

        uboot_bin = backup_dir / "mtd1_u-boot.bin"
        if uboot_bin.exists():
            env_info, _ = parse_uboot_env(uboot_bin)
            if env_info:
                lines = [
                    f"offset: {env_info['offset']}",
                    f"stored_crc32: {env_info['stored_crc32']}",
                    f"matched_env_size: {env_info['matched_env_size']}",
                    "--- variables ---",
                    *env_info["vars"],
                ]
                (backup_dir / "uboot_env_dump.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
                print(f"\n[+] U-Boot env parsed (size={env_info['matched_env_size']}, crc={env_info['stored_crc32']}):")
                for v in env_info["vars"]:
                    if any(v.startswith(k) for k in ("bootcmd=", "mtdparts=", "mtdids=", "bootargs=", "fdt_high=")):
                        print(f"    {v}")

        print(f"\n[SUCCESS] Full partition backup completed & SHA-256 verified at:\n  {backup_dir}")
    finally:
        if use_outbound_tcp:
            try:
                tc.cmd("rm -f /tmp/part.bin /tmp/zx_send.out", timeout=5.0)
            except Exception:
                pass
        if tftp is not None:
            tftp.stop()
        tc.close()


if __name__ == "__main__":
    main()
