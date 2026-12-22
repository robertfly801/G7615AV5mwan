#!/usr/bin/env python3
"""
ZTE ZXHN G7615AV5 No-TTL Automated Backup + ZTE-BootWeb / Legacy Flasher

Supported workflows:
  [Mode 1 - Experimental: ZTE-BootWeb Full Auto Flash]
    Stage 0: Auto-open stock Telnet via zteOnu.exe V3 (with root/Zte521 fallback)
             & mandatory full MTD backup (via firewall-free outbound TCP + SHA-256 verify)
    Stage 1: Push zx_bootweb_ctl + bootweb-g7615av5.uImage via outbound TCP (port 18089,
             CRC32 + SHA-256 verified) and install ZTE-BootWeb into unused mtd6 (middle @ 0x01100000),
             preserving OEM kernel1 (mtd7 @ 0x01700000) 100% untouched & protected; reboot to BootWeb
    Stage 2: Connect to BootWeb HTTP API (http://192.168.1.1/api/info), automatically rebuild
             unified 185 MiB UBI (0x04700000..0x10000000) if needed, upload & flash
             zwrt-zte-zx279133-zte_g7615av5-squashfs-sysupgrade.bin, and reboot into ZWRT
    Stage 3: Wait for permanent ZWRT SSH (root@192.168.1.1) & verify board, zte-boot status,
             /overlay space, and zwrt-ppu-selftest --quick

  [Mode 2 - BootWeb-Only (--bootweb-only)]
    Installs ZTE-BootWeb recovery console to mtd6 (middle), reboots into http://192.168.1.1/,
    and opens the browser so the user can flash firmware or download/restore backups manually.

  [Mode 3 - Default & Recommended in the menu: Legacy Two-Stage Initramfs (--legacy-initramfs)]
    Flashes initramfs.itb to idle OEM kernel slot, updates U-Boot env to 16 MiB kernel + 217 MiB UBI,
    boots ZWRT initramfs, and runs ubiformat + sysupgrade -n over SSH.
"""

import argparse
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import traceback
import webbrowser
import zlib
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backup_all_mtd import (
    REPO_ROOT,
    SimpleTFTPServer,
    TelnetClient,
    get_local_ip_for,
    inject_zx_recv,
    open_telnet_via_zteonu,
    push_file_outbound,
)


ZWRT_MTDPARTS = (
    "mtdparts=spi-nand0:256m@0x0(whole flash),3m@0x0(u-boot),2m@0x300000(others),"
    "2m@0x500000(parameter tags),2m@0x700000(wlan),8m@0x900000(usercfg),"
    "6m@0x1100000(middle),16m@0x1700000(kernel),217m@0x2700000(ubi)"
)
ZWRT_BOOTCMD = "mtd read spi-nand0 0x88000000 0x1700000 0x1400000; bootm 0x88000000#config-1; zxboot"

ENV_OFFSET = 0x280000
ENV_SIZE = 0x20000
ERASE_SIZE = 0x20000
WRITE_SIZE = 2048
MAX_INITRAMFS_SIZE = 20 * 1024 * 1024


EDITION_NAMES = {"full": "高大全版（主光猫）", "lite": "Lite 版（从光猫）"}


def make_bootcmd(initramfs_flash_addr: int, initramfs_read_len: int) -> str:
    if initramfs_flash_addr == 0x1700000:
        return ZWRT_BOOTCMD
    return (
        f"mtd read spi-nand0 0x88000000 0x1700000 0x1400000; bootm 0x88000000#config-1; "
        f"mtd read spi-nand0 0x88000000 0x{initramfs_flash_addr:x} 0x{initramfs_read_len:x}; "
        f"bootm 0x88000000#config-1; zxboot"
    )


def build_uboot_env_block(orig_env_bytes: bytes, bootcmd: str = ZWRT_BOOTCMD) -> bytes:
    if len(orig_env_bytes) != ENV_SIZE:
        raise ValueError(f"Expected {ENV_SIZE} bytes for U-Boot env, got {len(orig_env_bytes)}")
    stored_crc = struct.unpack("<I", orig_env_bytes[:4])[0]
    calc_crc = zlib.crc32(orig_env_bytes[4:]) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        raise RuntimeError(
            f"Current U-Boot env CRC32 mismatch! stored=0x{stored_crc:08x}, calc=0x{calc_crc:08x}. Aborting for safety."
        )

    body = orig_env_bytes[4:]
    end_idx = body.find(b"\x00\x00")
    if end_idx == -1:
        raise RuntimeError("Could not find double-NUL terminator in U-Boot env. Aborting.")
    raw_entries = [e.decode("ascii") for e in body[:end_idx].split(b"\x00") if e]

    env_map = {}
    for item in raw_entries:
        if "=" in item:
            k, v = item.split("=", 1)
            env_map[k] = v

    env_map["mtdparts"] = ZWRT_MTDPARTS
    env_map["initrd_high"] = "0x8f800000"
    env_map["bootcmd"] = bootcmd

    encoded = b"\x00".join(f"{k}={env_map[k]}".encode("ascii") for k in sorted(env_map.keys())) + b"\x00\x00"
    if len(encoded) > ENV_SIZE - 4:
        raise RuntimeError("New U-Boot env exceeds 128 KiB block size.")

    padded_body = encoded + b"\x00" * (ENV_SIZE - 4 - len(encoded))
    new_crc = zlib.crc32(padded_body) & 0xFFFFFFFF
    return struct.pack("<I", new_crc) + padded_body


def resolve_bind_ip(requested_ip: str, target_ip: str) -> str:
    if requested_ip:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((requested_ip, 0))
            return requested_ip
        except OSError:
            auto_ip = get_local_ip_for(target_ip)
            print(f"[!] Local IP {requested_ip} is not assigned on any NIC; auto-switching to {auto_ip}")
            return auto_ip
        finally:
            s.close()
    return get_local_ip_for(target_ip)


def wait_for_tcp(host: str, port: int, timeout: float = 120.0, label: str = "", bind_ip: str = "") -> bool:
    print(f"[*] Waiting for {host}:{port} {label} (bind={bind_ip or 'auto'}, timeout {int(timeout)}s)...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            if bind_ip:
                s.bind((bind_ip, 0))
            s.connect((host, port))
            print(f"[+] {host}:{port} is reachable!")
            return True
        except OSError:
            time.sleep(1.5)
        finally:
            s.close()
    return False


def ssh_cmd(
    host: str, command: str, timeout: float = 120.0, stdin_data: bytes = None, bind_ip: str = ""
) -> subprocess.CompletedProcess:
    cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "BatchMode=yes",
    ]
    if bind_ip:
        cmd.extend(["-b", bind_ip])
    cmd.extend([f"root@{host}", command])
    return subprocess.run(cmd, input=stdin_data, capture_output=True, timeout=timeout)


def bootweb_http_request(
    host: str,
    method: str,
    path: str,
    body: bytes = b"",
    timeout: float = 30.0,
    bind_ip: str = "",
    show_progress: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    """Direct raw-socket HTTP/1.1 client for BootWeb.
    - Binds exact local NIC IP (multi-NIC safe)
    - Completely bypasses Windows system HTTP_PROXY / Clash / v2rayN proxies
    - Sends exact Content-Length without chunked encoding or 100-continue
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(min(timeout, 10.0))
    if bind_ip:
        s.bind((bind_ip, 0))
    s.connect((host, 80))
    s.settimeout(timeout)

    try:
        hdr_lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}",
            "Connection: close",
        ]
        if body or method == "POST":
            hdr_lines.append("Content-Type: application/octet-stream")
            hdr_lines.append(f"Content-Length: {len(body)}")
        raw_hdr = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii")
        s.sendall(raw_hdr)

        if body:
            total = len(body)
            mv = memoryview(body)
            sent = 0
            last_pct = -1
            while sent < total:
                end = min(sent + 32768, total)
                s.sendall(mv[sent:end])
                sent = end
                if show_progress:
                    pct = (sent * 100) // total
                    if pct != last_pct and (pct % 5 == 0 or sent == total):
                        print(f"\r    Uploading firmware to BootWeb: {pct:3d}% ({sent}/{total} bytes)", end="", flush=True)
                        last_pct = pct
            if show_progress:
                print("\n    [*] Upload complete; waiting for BootWeb NAND flash & verification...")

        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except ConnectionResetError:
                # /api/reboot may reset TCP immediately after replying
                break
            if not b:
                break
            chunks.append(b)
    finally:
        s.close()

    resp = b"".join(chunks)
    sep = resp.find(b"\r\n\r\n")
    if sep == -1:
        return 0, {}, resp
    head_txt = resp[:sep].decode("iso-8859-1", errors="replace")
    resp_body = resp[sep + 4 :]
    lines = head_txt.split("\r\n")
    status_code = 0
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, resp_body


def probe_bootweb_info(host: str, bind_ip: str = "", timeout: float = 2.0) -> dict | None:
    try:
        code, _, body = bootweb_http_request(host, "GET", "/api/info", timeout=timeout, bind_ip=bind_ip)
        if code == 200 and body:
            data = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(data, dict) and "ubi_ready" in data and "model" in data:
                return data
    except Exception:
        pass
    return None


class BootWebTimeout(RuntimeError):
    """BootWeb /api/info never answered. Reported without a traceback."""


class UserAbort(RuntimeError):
    """The user declined a confirmation. Reported without a traceback."""


def wait_for_bootweb(host: str, timeout: float = 75.0, bind_ip: str = "") -> dict:
    print(f"[*] Waiting for ZTE BootWeb recovery console at http://{host}/ (timeout {int(timeout)}s)...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        info = probe_bootweb_info(host, bind_ip=bind_ip, timeout=2.0)
        if info is not None:
            print(
                f"[+] BootWeb is ONLINE! model={info.get('model')} | version={info.get('version')} | "
                f"ubi_ready={info.get('ubi_ready')} | fw_ok={info.get('fw_ok')} | oem_k1_ok={info.get('oem_k1_ok')}"
            )
            return info
        time.sleep(1.5)
    raise BootWebTimeout(f"Timed out waiting for ZTE BootWeb at http://{host}/ (check LAN2/LAN3/LAN4 cable & static IP 192.168.1.100/24)")


# Field names of the stock ZTE login form (home/httpd/login_t.gch in the stock
# rootfs). Any of them in the page at / means the stock firmware is running.
STOCK_LOGIN_MARKERS = (b"Frm_Username", b"Frm_Logintoken", b"Frm_Password")


def http_get_page(host: str, path: str = "/", timeout: float = 5.0, bind_ip: str = "", max_bytes: int = 262144):
    """GET a page over a raw socket (no system proxy). Returns (status, headers, body),
    or None if nothing accepts the TCP connection. A read timeout ends the body
    instead of failing, so a server that ignores 'Connection: close' still counts.
    Follows one redirect on the same host."""
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(min(timeout, 5.0))
        try:
            if bind_ip:
                s.bind((bind_ip, 0))
            s.connect((host, 80))
        except OSError:
            s.close()
            return None
        chunks = []
        try:
            s.settimeout(timeout)
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            got = 0
            while got < max_bytes:
                try:
                    b = s.recv(65536)
                except (socket.timeout, ConnectionResetError):
                    break
                if not b:
                    break
                chunks.append(b)
                got += len(b)
        except OSError:
            pass
        finally:
            s.close()

        resp = b"".join(chunks)
        sep = resp.find(b"\r\n\r\n")
        if sep == -1:
            return 0, {}, resp
        lines = resp[:sep].decode("iso-8859-1", errors="replace").split("\r\n")
        parts = lines[0].split(" ", 2) if lines else []
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = resp[sep + 4 :]
        loc = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and loc:
            m = re.match(r"^https?://([^/:]+)(?::80)?(/.*)?$", loc)
            if m and m.group(1) == host:
                path = m.group(2) or "/"
                continue
            if loc.startswith("/"):
                path = loc
                continue
        return status, headers, body
    return status, headers, body


def classify_web_page(page) -> str:
    """'none' (no TCP), 'stock', 'bootweb', 'zwrt' or 'unknown'."""
    if page is None:
        return "none"
    _, _, body = page
    if any(m in body for m in STOCK_LOGIN_MARKERS):
        return "stock"
    if b"BootWeb" in body:
        return "bootweb"
    if b"luci" in body.lower():
        return "zwrt"
    return "unknown"


def diagnose_bootweb_timeout(host: str, bind_ip: str = "", wait: float = 120.0):
    """Called after BootWeb did not answer following an install + reboot.
    Keeps polling for a while; returns the /api/info dict if BootWeb shows up
    late, otherwise prints what was found and returns the page class."""
    print("\n[!] 等待 BootWeb 超时。可能是以下两种情况之一：")
    print("    A. BootWeb 已经启动，但网口初始化失败，卡在恢复台里（电脑连不上，只能断电恢复）；")
    print("    B. BootWeb 没有执行（或执行后立即返回），U-Boot 回落到原厂启动链，原厂系统正在启动。")
    print(f"[*] 先不要断电。继续探测 {host} 最多 {int(wait)} 秒，判断是哪一种...")
    deadline = time.time() + wait
    last_class, last_page = "none", None
    while time.time() < deadline:
        info = probe_bootweb_info(host, bind_ip=bind_ip, timeout=2.0)
        if info is not None:
            print(f"[+] BootWeb 现在上线了（比预期慢）：model={info.get('model')} version={info.get('version')}")
            return info
        page = http_get_page(host, "/", timeout=5.0, bind_ip=bind_ip)
        cls = classify_web_page(page)
        if cls == "stock":
            print("\n[结论] BootWeb 没接管，原厂已启动。")
            print(f"       http://{host}/ 返回的是原厂登录页：U-Boot 执行 BootWeb 失败后回落到了原厂系统（情况 B）。")
            print("       原厂系统完好（kernel1 只读保留），断电重启也会回到原厂。")
            print("       请不要反复重试 [1]/[2]。请先把本窗口输出（先打码序列号、MAC、Telnet 账号）")
            print("       和上面打印的 BOOT 版本反馈到 issue。")
            print("       注意：这台机器现在装着 BootWeb，「已装 BootWeb 的机器再走模式 [3]」还没有实测过。")
            return cls
        if cls == "bootweb":
            print(f"\n[结论] http://{host}/ 返回的是 BootWeb 页面，但 /api/info 接口没有正常应答（情况 A 的变体）。")
            print("       BootWeb 已经接管；请用浏览器打开该地址看看能否操作，并把结果反馈到 issue。")
            return cls
        if cls == "zwrt":
            print(f"\n[结论] http://{host}/ 是 ZWRT/OpenWrt 页面，设备已启动到 ZWRT，不是 BootWeb。")
            return cls
        if cls != "none":
            last_class, last_page = cls, page
        time.sleep(3.0)

    if last_class != "none":
        status, _, body = last_page
        print(f"\n[结论] {host}:80 有响应但无法识别（HTTP {status}），既不是 BootWeb 接口，也不是原厂登录页。")
        print(f"       页面开头: {body[:200]!r}")
        print(f"       请用浏览器打开 http://{host}/ 看看是什么页面，并把结果反馈到 issue。")
    else:
        print(f"\n[结论] {int(wait)} 秒内 {host}:80 始终无法连接。")
        print("       可能是情况 A（BootWeb 起来了但网口没起来），也可能只是网线/网口/网卡设置问题，脚本无法区分。")
        print("       请先不要断电，检查并记录：")
        print("        1. 网线是否插在 LAN2/LAN3/LAN4（不要插 2.5G 口），电脑网卡是否仍是 192.168.1.100/24；")
        print(f"        2. 运行 ping -n 10 {host} 和 arp -a，保存结果；")
        print("        3. 面板上哪些灯常亮、哪些在闪；")
        print("       然后断电重启，记录重启后是否回到原厂，再把以上信息反馈到 issue。")
    return last_class


def wait_for_bootweb_after_install(host: str, timeout: float = 75.0, bind_ip: str = "") -> dict:
    try:
        return wait_for_bootweb(host, timeout=timeout, bind_ip=bind_ip)
    except BootWebTimeout:
        res = diagnose_bootweb_timeout(host, bind_ip=bind_ip)
        if isinstance(res, dict):
            return res
        raise BootWebTimeout(f"BootWeb did not come up at http://{host}/ (diagnosis: {res})")


# BOOT (U-Boot) versions whose bootcmd handling ('mtd read spi-nand0 ...', used by
# both zx_bootweb_ctl and the legacy flow) has been checked on real units.
VERIFIED_BOOT_VERSIONS = {"V3.0.6P1N6"}
BOOT_VERSION_RE = re.compile(rb"V\d+\.\d+\.\d+P\d+N\d+")


def read_boot_version(mtd1_bytes: bytes) -> tuple[str | None, str | None]:
    """Return (version, build) from a mtd1 (u-boot) dump. Prefers the
    'versioninfo=U-Boot <ver> <yyyymmddhhmmss>' env entry, falls back to the
    tag in the U-Boot image followed by its 'YYYY-MM-DD HH:MM:SS' stamp."""
    m = re.search(rb"versioninfo=U-Boot (V\d+\.\d+\.\d+P\d+N\d+) (\d{14})", mtd1_bytes)
    if m:
        d = m.group(2).decode()
        return m.group(1).decode(), f"{d[0:4]}-{d[4:6]}-{d[6:8]} {d[8:10]}:{d[10:12]}:{d[12:14]}"
    m = BOOT_VERSION_RE.search(mtd1_bytes[:ENV_OFFSET])
    if not m:
        return None, None
    stamp = re.match(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", mtd1_bytes[m.start() + 0x10 : m.start() + 0x23])
    return m.group().decode(), (stamp.group().decode() if stamp else None)


def find_new_backup_dir(out_root: Path, since: float) -> Path | None:
    """Newest backup directory under out_root that holds mtd1_u-boot.bin and was
    written at or after 'since' (other folders in backups/ are ignored)."""
    if not out_root.is_dir():
        return None
    found = []
    for d in out_root.iterdir():
        f = d / "mtd1_u-boot.bin"
        if d.is_dir() and f.is_file() and f.stat().st_mtime >= since - 2:
            found.append((f.stat().st_mtime, d))
    return max(found)[1] if found else None


def confirm_boot_version(backup_dir: Path | None, allow_unverified: bool = False, legacy: bool = False) -> None:
    """Print the BOOT version from the mtd1 backup; ask for a typed 'yes' when it
    is not in VERIFIED_BOOT_VERSIONS or cannot be read. EOF aborts."""
    version = build = None
    if backup_dir is not None and (backup_dir / "mtd1_u-boot.bin").is_file():
        version, build = read_boot_version((backup_dir / "mtd1_u-boot.bin").read_bytes())
    if version:
        print(f"[+] BOOT 版本（来自 mtd1 备份）: {version}" + (f"  构建时间 {build}" if build else ""))
    else:
        print("[!] 没能读到 BOOT 版本（没有可用的 mtd1_u-boot.bin 备份，或备份里找不到版本串）。")
    if version in VERIFIED_BOOT_VERSIONS:
        return
    print(f"[!] 这个 BOOT 版本还没验证过（已验证: {', '.join(sorted(VERIFIED_BOOT_VERSIONS))}）。")
    print("    刷机会把 U-Boot 启动命令改成 'mtd read spi-nand0 ...'，只在已验证的 BOOT 上实测过。")
    if legacy:
        print("    模式 [3] 会同时改写 mtdparts；如果这个 BOOT 不支持该命令，结果未知，可能需要 TTL 才能救回。")
    else:
        print("    BootWeb 启动链最后会执行 bootcmd_orig；如果这个 BOOT 不支持该命令，按设计会回落到原厂系统（未实测）。")
    if allow_unverified:
        print("[!] 已指定 --allow-unverified-boot，继续。")
        return
    print("    确认继续请输入 yes 并回车（其他输入取消）: ", end="", flush=True)
    try:
        ans = input().strip().lower()
    except EOFError:
        ans = ""
    if ans != "yes":
        raise UserAbort("BOOT 版本未验证，已取消（尚未写入闪存）。")


def backup_via_bootweb_http(host: str, info: dict, out_root: Path, bind_ip: str = "") -> Path:
    parts = info.get("parts") or []
    if not parts:
        raise RuntimeError("BootWeb /api/info did not return MTD partition list for backup")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = out_root / f"G7615AV5_BootWeb_{ts}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    (backup_dir / "bootweb_info.json").write_text(json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # If UBI was already rebuilt earlier, mtd8+ already holds UBI rather than stock OEM partitions;
    # still back up mtd0..kernel1 (or all partitions if ubi_ready is False).
    ubi_already = bool(info.get("ubi_ready"))
    split_idx = next((i for i, p in enumerate(parts) if p.get("name") == "kernel1"), 7)
    to_dump = parts[: split_idx + 1] if ubi_already else parts

    print(f"\n=== [Stage 0] Downloading {len(to_dump)} MTD partitions via BootWeb HTTP (/api/backup) ===")
    print(f"[+] Backup directory: {backup_dir}")
    sha_records = []
    for p in to_dump:
        idx = p["idx"]
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(p["name"]))
        exp_sz = int(p["size"])
        fname = f"mtd{idx}_{name}.bin"
        t0 = time.time()
        print(f"[*] Downloading mtd{idx} ({name}, {exp_sz / 1048576:.2f} MiB)...")
        code, _, data = bootweb_http_request(host, "GET", f"/api/backup?mtd={idx}", timeout=180.0, bind_ip=bind_ip)
        if code != 200 or len(data) != exp_sz:
            raise RuntimeError(f"BootWeb HTTP backup failed for mtd{idx} ({name}): HTTP {code}, got {len(data)} / {exp_sz} bytes")
        out_path = backup_dir / fname
        out_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        dt = max(time.time() - t0, 0.01)
        print(f"    [OK] {fname} ({exp_sz} bytes, {dt:.1f}s, {(exp_sz / 1048576) / dt:.2f} MiB/s) sha256={digest[:16]}...")
        sha_records.append(f"{digest}  {fname}")

    (backup_dir / "SHA256SUMS.txt").write_text("\n".join(sha_records) + "\n", encoding="utf-8")
    print(f"[+] BootWeb HTTP partition backup verified & saved to: {backup_dir}")
    return backup_dir


def install_bootweb_over_telnet(
    ip: str,
    t_user: str,
    t_pass: str,
    recv_b64_path: Path,
    ctl_path: Path,
    bootweb_uimage_path: Path,
    bind_ip: str = "",
) -> None:
    if not recv_b64_path.is_file():
        raise FileNotFoundError(f"Missing {recv_b64_path}")
    if not ctl_path.is_file():
        raise FileNotFoundError(f"Missing {ctl_path}")
    if not bootweb_uimage_path.is_file():
        raise FileNotFoundError(f"Missing {bootweb_uimage_path}")

    bw_bytes = bootweb_uimage_path.read_bytes()
    ctl_bytes = ctl_path.read_bytes()
    if struct.unpack(">I", bw_bytes[:4])[0] != 0x27051956 or b"G7615AV5 BootWeb" not in bw_bytes[:64]:
        raise RuntimeError(f"{bootweb_uimage_path.name} is not a valid G7615AV5 BootWeb uImage!")

    print("\n=== [Stage 1] Installing ZTE-BootWeb to mtd6 (middle @ 0x01100000, OEM kernel1 preserved) ===")
    tc = TelnetClient(ip, bind_ip=bind_ip)
    tc.login(t_user, t_pass)
    try:
        proc_mtd = tc.cmd("cat /proc/mtd")
        if (
            'mtd1: 00300000 00020000 "u-boot"' not in proc_mtd
            or 'mtd6: 00600000 00020000 "middle"' not in proc_mtd
            or 'mtd7: 03000000 00020000 "kernel1"' not in proc_mtd
            or 'mtd8: 03000000 00020000 "kernel2"' not in proc_mtd
        ):
            raise RuntimeError(f"Safety check failed: unexpected G7615AV5 /proc/mtd layout!\n{proc_mtd}")

        print("[1/3] Injecting outbound TCP receiver zx_recv (firewall-free)...")
        inject_zx_recv(tc, recv_b64_path)

        print(f"[2/3] Pushing {bootweb_uimage_path.name} ({len(bw_bytes)} B) & zx_bootweb_ctl ({len(ctl_bytes)} B) with CRC32 + SHA-256 check...")
        push_file_outbound(tc, ip, "bootweb-g7615av5.uImage", bw_bytes, bind_ip=bind_ip)
        push_file_outbound(tc, ip, "zx_bootweb_ctl", ctl_bytes, bind_ip=bind_ip)

        print("[*] Running zx_bootweb_ctl install /tmp/bootweb-g7615av5.uImage ...")
        inst_out, inst_rc = tc.cmd_rc(
            "chmod 755 /tmp/zx_bootweb_ctl && /tmp/zx_bootweb_ctl install /tmp/bootweb-g7615av5.uImage",
            timeout=45.0,
        )
        print(inst_out)
        if inst_rc != 0:
            raise RuntimeError(f"zx_bootweb_ctl install failed (rc={inst_rc}):\n{inst_out}")

        st_out, st_rc = tc.cmd_rc("/tmp/zx_bootweb_ctl status", timeout=15.0)
        print(st_out)
        tc.cmd(
            "rm -f /tmp/zx_recv /tmp/bootweb-g7615av5.uImage /tmp/zx_bootweb_ctl /upgtempfile/zx_recv",
            timeout=10.0,
        )
        if st_rc != 0 or "bootweb: installed" not in st_out or "boot_mode: bootweb" not in st_out:
            raise RuntimeError(f"Unexpected zx_bootweb_ctl status after install:\n{st_out}")

        print("[3/3] Rebooting ONU into ZTE BootWeb recovery console (http://192.168.1.1/, ~20-25s)...")
        try:
            tc.sock.sendall(b"sync; reboot\n")
            time.sleep(2.0)
        except OSError:
            pass
    finally:
        tc.close()


def flash_zwrt_via_bootweb(ip: str, sysupgrade_path: Path, bind_ip: str = "", force_rebuild_ubi: bool = False) -> None:
    info = wait_for_bootweb_after_install(ip, timeout=75.0, bind_ip=bind_ip)
    model = str(info.get("model", ""))
    if "7615AV5" not in model.upper():
        raise RuntimeError(f"BootWeb reported unexpected device model '{model}' (expected G7615AV5)! Aborting.")

    print("\n=== [Stage 2] Flashing ZWRT Full sysupgrade.bin via ZTE BootWeb HTTP API ===")
    if (not info.get("ubi_ready")) or force_rebuild_ubi:
        print("[*] Rebuilding unified 185 MiB UBI (0x04700000..0x10000000, OEM kernel1 @ 0x01700000 untouched)...")
        code, _, body = bootweb_http_request(ip, "POST", "/api/rebuild_ubi", timeout=90.0, bind_ip=bind_ip)
        txt = body.decode("utf-8", errors="replace")
        try:
            j = json.loads(txt)
        except Exception:
            raise RuntimeError(f"/api/rebuild_ubi returned non-JSON (HTTP {code}): {txt}")
        print(f"    BootWeb: {j.get('msg', txt)}")
        if not j.get("ok"):
            raise RuntimeError(f"BootWeb UBI rebuild failed: {j}")
        try:
            info = wait_for_bootweb(ip, timeout=15.0, bind_ip=bind_ip)
        except BootWebTimeout:
            raise RuntimeError("BootWeb stopped answering right after /api/rebuild_ubi!") from None
        if not info.get("ubi_ready"):
            raise RuntimeError("BootWeb still reports ubi_ready=false after /api/rebuild_ubi!")
    else:
        print("[+] Unified 185 MiB UBI is already initialized (ubi_ready=true); skipping UBI rebuild.")

    fw_bytes = sysupgrade_path.read_bytes()
    fw_sha = hashlib.sha256(fw_bytes).hexdigest()
    print(f"[*] Uploading {sysupgrade_path.name} ({len(fw_bytes)} bytes, sha256={fw_sha[:16]}...) to POST /api/flash ...")
    code, _, body = bootweb_http_request(
        ip, "POST", "/api/flash", body=fw_bytes, timeout=240.0, bind_ip=bind_ip, show_progress=True
    )
    txt = body.decode("utf-8", errors="replace")
    try:
        j = json.loads(txt)
    except Exception:
        raise RuntimeError(f"/api/flash returned non-JSON (HTTP {code}): {txt}")
    print(f"    BootWeb: {j.get('msg', txt)}")
    if not j.get("ok"):
        raise RuntimeError(f"BootWeb firmware flash failed: {j}")

    print("[*] Sending POST /api/reboot to boot into permanent ZWRT...")
    try:
        code, _, body = bootweb_http_request(ip, "POST", "/api/reboot", timeout=15.0, bind_ip=bind_ip)
        if body:
            print(f"    BootWeb: {body.decode('utf-8', errors='replace').strip()}")
    except OSError:
        # SoC reset may drop connection immediately
        pass


def run_legacy_initramfs_flow(
    args,
    local_ip: str,
    initramfs_path: Path,
    sysupgrade_path: Path,
) -> None:
    initramfs_bytes = initramfs_path.read_bytes()
    if initramfs_bytes[:4] != b"\xd0\x0d\xfe\xed":
        raise RuntimeError(f"{initramfs_path.name} is not a valid FIT/FDT image (bad magic {initramfs_bytes[:4].hex()})")
    if len(initramfs_bytes) > MAX_INITRAMFS_SIZE:
        raise RuntimeError(f"{initramfs_path.name} is {len(initramfs_bytes)} bytes (> 20 MiB bootcmd read window)! Aborting.")

    print(f"[+] Initramfs : {initramfs_path.name} ({len(initramfs_bytes)} bytes, {len(initramfs_bytes)/1048576:.2f} MiB)")

    if not args.stage2_only:
        t_user, t_pass = args.telnet_user, args.telnet_pass
        if not t_user:
            t_user, t_pass = open_telnet_via_zteonu(
                Path(args.zteonu), args.ip, args.http_port, args.web_user, args.web_pass
            )

        if not args.backup_dir:
            print("\n=== [Stage 0] Running mandatory full MTD backup first ===")
            backup_started = time.time()
            subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "backup_all_mtd.py"),
                    "--ip", args.ip,
                    "--telnet-user", t_user,
                    "--telnet-pass", t_pass,
                    "--out-root", args.out_root,
                    "--bind-ip", local_ip,
                ],
                check=True,
            )
            backup_dir = find_new_backup_dir(Path(args.out_root), backup_started)
            if backup_dir is None:
                raise FileNotFoundError(f"Backup finished but no new backup with mtd1_u-boot.bin found in {args.out_root}")
        else:
            backup_dir = Path(args.backup_dir)

        uboot_backup = backup_dir / "mtd1_u-boot.bin"
        if not uboot_backup.is_file():
            raise FileNotFoundError(f"Missing {uboot_backup}; refusing to flash without verified u-boot backup!")
        confirm_boot_version(backup_dir, allow_unverified=args.allow_unverified_boot, legacy=True)

        orig_env = uboot_backup.read_bytes()[ENV_OFFSET : ENV_OFFSET + ENV_SIZE]
        work_dir = backup_dir / "flash_staging"
        work_dir.mkdir(exist_ok=True)

        pad_len = ((len(initramfs_bytes) + WRITE_SIZE - 1) // WRITE_SIZE) * WRITE_SIZE
        erase_len = ((pad_len + ERASE_SIZE - 1) // ERASE_SIZE) * ERASE_SIZE
        padded_itb = initramfs_bytes + b"\xff" * (pad_len - len(initramfs_bytes))
        staged_itb = work_dir / "initramfs_padded.itb"
        staged_itb.write_bytes(padded_itb)
        itb_sha = hashlib.sha256(padded_itb).hexdigest()

        mtd_flash_src = Path(args.mtd_flash)
        if not mtd_flash_src.is_file():
            raise FileNotFoundError(f"Missing static aarch64 flasher helper: {mtd_flash_src}")
        helper_bytes = mtd_flash_src.read_bytes()
        (work_dir / "mtd_flash_aarch64").write_bytes(helper_bytes)
        helper_sha = hashlib.sha256(helper_bytes).hexdigest()

        print("\n=== [Stage 1 - Legacy] Flashing initramfs.itb to idle kernel slot & updating U-Boot env @ 0x280000 ===")
        tc = TelnetClient(args.ip, bind_ip=local_ip)
        tc.login(t_user, t_pass)

        recv_b64 = Path(args.zx_recv)
        use_outbound = recv_b64.is_file()
        tftp = None
        if not use_outbound:
            tftp = SimpleTFTPServer(local_ip, work_dir, port=args.tftp_port)
            tftp.start()

        try:
            proc_mtd = tc.cmd("cat /proc/mtd")
            cmdline = tc.cmd("cat /proc/cmdline")
            if (
                'mtd1: 00300000 00020000 "u-boot"' not in proc_mtd
                or 'mtd7: 03000000 00020000 "kernel1"' not in proc_mtd
                or 'mtd8: 03000000 00020000 "kernel2"' not in proc_mtd
            ):
                raise RuntimeError(f"Unexpected /proc/mtd layout! Aborting:\n{proc_mtd}")

            if "root=/dev/mtdblock12" in cmdline:
                target_mtd = "/dev/mtd8"
                target_base = 0x04700000
                target_size = 0x03000000
                print("[+] Active stock rootfs is rootfs1 (mtdblock12) -> flashing initramfs to IDLE mtd8 (kernel2 @ 0x04700000)")
            elif "root=/dev/mtdblock13" in cmdline:
                target_mtd = "/dev/mtd7"
                target_base = 0x01700000
                target_size = 0x03000000
                print("[+] Active stock rootfs is rootfs2 (mtdblock13) -> flashing initramfs to IDLE mtd7 (kernel1 @ 0x01700000)")
            else:
                raise RuntimeError(f"Unrecognized active rootfs in /proc/cmdline! Aborting:\n{cmdline}")

            tc.cmd("rm -f /tmp/itb.bin /tmp/env.bin /tmp/verify.bin /tmp/mtd_flash")
            if use_outbound:
                inject_zx_recv(tc, recv_b64)
                push_file_outbound(tc, args.ip, "mtd_flash", helper_bytes, bind_ip=local_ip)
                tc.cmd("chmod +x /tmp/mtd_flash")
                print(f"[*] Transferring initramfs_padded.itb ({pad_len} bytes) via outbound TCP...")
                push_file_outbound(tc, args.ip, "itb.bin", padded_itb, bind_ip=local_ip)
            else:
                out = tc.cmd(
                    f"tftp -g -r mtd_flash_aarch64 -l /tmp/mtd_flash {local_ip} {tftp.port} && chmod +x /tmp/mtd_flash && sha256sum /tmp/mtd_flash",
                    timeout=60.0,
                )
                if helper_sha not in out.lower():
                    raise RuntimeError(f"mtd_flash SHA-256 mismatch:\n{out}")
                out = tc.cmd(
                    f"tftp -g -r initramfs_padded.itb -l /tmp/itb.bin {local_ip} {tftp.port} && sha256sum /tmp/itb.bin",
                    timeout=180.0,
                )
                if itb_sha not in out.lower():
                    raise RuntimeError(f"initramfs SHA-256 mismatch:\n{out}")

            mtd_offset = 0
            while True:
                if mtd_offset + erase_len > target_size:
                    raise RuntimeError(
                        f"No contiguous {erase_len:#x}-byte bad-block-free window found in {target_mtd}! Aborting BEFORE touching U-Boot env."
                    )
                print(f"[*] Flashing /tmp/itb.bin to {target_mtd} @ 0x{mtd_offset:x} (len=0x{pad_len:x})...")
                out = tc.cmd(f"/tmp/mtd_flash write {target_mtd} 0x{mtd_offset:x} /tmp/itb.bin", timeout=240.0)
                print(f"    {out}")
                if "MTD_FLASH_OK:" in out:
                    break
                m_bb = re.search(r"bad block detected at 0x([0-9a-fA-F]+)", out)
                if m_bb:
                    bb_off = int(m_bb.group(1), 16)
                    mtd_offset = ((bb_off // ERASE_SIZE) + 1) * ERASE_SIZE
                    print(f"[!] Bad block at {target_mtd}+0x{bb_off:x}; skipping to 0x{mtd_offset:x}")
                    continue
                raise RuntimeError(f"mtd_flash {target_mtd} failed:\n{out}")

            out = tc.cmd(
                f"rm -f /tmp/itb.bin && mtd_debug read {target_mtd} 0x{mtd_offset:x} 0x{pad_len:x} /tmp/verify.bin && sha256sum /tmp/verify.bin && rm -f /tmp/verify.bin",
                timeout=180.0,
            )
            if itb_sha not in out.lower():
                raise RuntimeError(f"CRITICAL: {target_mtd} readback SHA-256 mismatch!\n{out}")

            initramfs_flash_addr = target_base + mtd_offset
            bootcmd_to_write = make_bootcmd(initramfs_flash_addr, erase_len)
            new_env_bytes = build_uboot_env_block(orig_env, bootcmd=bootcmd_to_write)
            (work_dir / "new_uboot_env.bin").write_bytes(new_env_bytes)
            env_sha = hashlib.sha256(new_env_bytes).hexdigest()

            if use_outbound:
                push_file_outbound(tc, args.ip, "env.bin", new_env_bytes, bind_ip=local_ip)
            else:
                out = tc.cmd(f"tftp -g -r new_uboot_env.bin -l /tmp/env.bin {local_ip} {tftp.port} && sha256sum /tmp/env.bin", timeout=60.0)
                if env_sha not in out.lower():
                    raise RuntimeError(f"new_uboot_env.bin SHA-256 mismatch:\n{out}")

            out = tc.cmd(f"/tmp/mtd_flash write /dev/mtd1 0x{ENV_OFFSET:x} /tmp/env.bin", timeout=60.0)
            print(f"    {out}")
            if "MTD_FLASH_OK:" not in out:
                raise RuntimeError(f"mtd_flash /dev/mtd1 0x280000 failed:\n{out}")

            out = tc.cmd(f"mtd_debug read /dev/mtd1 0x{ENV_OFFSET:x} 0x{ENV_SIZE:x} /tmp/verify_env.bin && sha256sum /tmp/verify_env.bin", timeout=60.0)
            if env_sha not in out.lower():
                raise RuntimeError(f"U-Boot env readback SHA-256 mismatch:\n{out}")

            print("[*] Syncing and rebooting into ZWRT initramfs...")
            tc.cmd("sync; reboot", timeout=10.0)
        finally:
            if tftp is not None:
                tftp.stop()
            tc.close()

        time.sleep(25)
        if not wait_for_tcp(args.ip, 22, timeout=120.0, label="(ZWRT initramfs SSH)", bind_ip=local_ip):
            raise RuntimeError("Timed out waiting for ZWRT initramfs SSH on port 22!")
        time.sleep(5)

    precheck_sysupgrade_image(sysupgrade_path)
    print("\n=== [Stage 2 - Legacy] Formatting UBI & flashing permanent sysupgrade.bin ===")
    r = ssh_cmd(args.ip, "cat /tmp/sysinfo/board_name; echo ---; cat /proc/mtd", bind_ip=local_ip)
    if r.returncode != 0:
        raise RuntimeError(f"SSH to ZWRT initramfs failed: {r.stderr.decode(errors='replace')}")
    info_txt = r.stdout.decode(errors="replace")
    print(info_txt)
    # Exact geometry match, partition resolved by name (never hardcode mtd7).
    import re as _re
    board_line = info_txt.split("---")[0].strip()
    m = _re.search(r'^mtd(\d+): 0d900000 00020000 "ubi"$', info_txt, _re.M)
    k = _re.search(r'^mtd(\d+): 01000000 00020000 "kernel"$', info_txt, _re.M)
    if board_line != "zte,g7615av5" or not m or not k:
        raise RuntimeError(f"Unexpected ZWRT initramfs board/mtd geometry! Aborting:\n{info_txt}")
    ubi_idx = int(m.group(1))
    r = ssh_cmd(args.ip, f"cat /sys/class/mtd/mtd{ubi_idx}/offset /sys/class/mtd/mtd{ubi_idx}/size", bind_ip=local_ip)
    vals = r.stdout.decode(errors="replace").split()
    if r.returncode != 0 or len(vals) != 2 or int(vals[0]) != LEGACY_UBI_OFFSET or int(vals[1]) != LEGACY_UBI_SIZE:
        raise RuntimeError(f"ubi geometry mismatch (offset/size {vals}); aborting before format")

    sysup_bytes = sysupgrade_path.read_bytes()
    sysup_sha = hashlib.sha256(sysup_bytes).hexdigest()
    print(f"[*] Uploading {sysupgrade_path.name} ({len(sysup_bytes)} bytes) to /tmp/sysupgrade.bin via SSH...")
    r = ssh_cmd(args.ip, "cat > /tmp/sysupgrade.bin && sha256sum /tmp/sysupgrade.bin", timeout=180.0, stdin_data=sysup_bytes, bind_ip=local_ip)
    out = r.stdout.decode(errors="replace")
    if r.returncode != 0 or sysup_sha not in out.lower():
        raise RuntimeError(f"Upload/SHA-256 failed! rc={r.returncode}, out={out}, err={r.stderr.decode(errors='replace')}")
    print(f"[+] /tmp/sysupgrade.bin uploaded & SHA-256 verified ({sysup_sha[:16]}...)")

    # Validate with the on-device checker BEFORE formatting anything.
    r = ssh_cmd(args.ip, "sysupgrade -T /tmp/sysupgrade.bin", timeout=120.0, bind_ip=local_ip)
    if r.returncode != 0:
        raise RuntimeError(f"sysupgrade -T rejected the image (rc={r.returncode}); flash untouched:\n{r.stdout.decode(errors='replace')}{r.stderr.decode(errors='replace')}")
    print("[+] sysupgrade -T passed; formatting ubi and flashing")
    r = ssh_cmd(args.ip, f"ubidetach -m {ubi_idx} 2>/dev/null || true; ubiformat /dev/mtd{ubi_idx} -y && sysupgrade -n /tmp/sysupgrade.bin", timeout=180.0, bind_ip=local_ip)
    print(r.stdout.decode(errors="replace"))
    if r.stderr:
        print(r.stderr.decode(errors="replace"))



# Audit C5: validate the image locally BEFORE any flash-touching stage,
# and bind validation to the exact target partition geometry. Geometry
# constants mirror firmware lib/functions/zte_layout.sh (legacy-217).
LEGACY_UBI_OFFSET = 0x2700000
LEGACY_UBI_SIZE = 0xD900000
LEGACY_KERNEL_MAX = 0x1000000

def precheck_sysupgrade_image(path: Path) -> None:
    import tarfile, io
    data = path.read_bytes()
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data))
        names = set(tf.getnames())
    except Exception as e:
        raise RuntimeError(f"sysupgrade image is not a readable tar: {e}")
    base = "sysupgrade-zte_g7615av5"
    for member in (f"{base}/CONTROL", f"{base}/kernel", f"{base}/root"):
        if member not in names:
            raise RuntimeError(f"sysupgrade image missing {member}; refusing before flash")
    kernel = tf.extractfile(f"{base}/kernel").read()
    root_head = tf.extractfile(f"{base}/root").read(4)
    root_size = tf.getmember(f"{base}/root").size
    if kernel[:4] != bytes.fromhex("d00dfeed"):
        raise RuntimeError("kernel member is not a FIT image; refusing before flash")
    if len(kernel) > LEGACY_KERNEL_MAX:
        raise RuntimeError(f"kernel {len(kernel)} exceeds legacy kernel MTD {LEGACY_KERNEL_MAX}")
    if root_head != b"hsqs":
        raise RuntimeError("root member is not squashfs; refusing before flash")
    if root_size > LEGACY_UBI_SIZE - 16 * 1024 * 1024:
        raise RuntimeError(f"root {root_size} does not fit legacy ubi budget")
    print(f"[+] Local image precheck OK (kernel {len(kernel)}, root {root_size})")

def verify_permanent_zwrt(ip: str, bind_ip: str = "") -> None:
    print("\n=== [Stage 3] Waiting for permanent ZWRT boot & running selftest ===")
    time.sleep(32)
    if not wait_for_tcp(ip, 22, timeout=150.0, label="(Permanent ZWRT SSH)", bind_ip=bind_ip):
        raise RuntimeError("Timed out waiting for permanent ZWRT SSH on port 22!")
    time.sleep(8)

    r = ssh_cmd(
        ip,
        "cat /etc/os-release; echo ===BOARD===; cat /tmp/sysinfo/model /tmp/sysinfo/board_name; "
        "echo ===MTD===; cat /proc/mtd; echo ===BOOTWEB===; zte-boot status 2>&1 || true; "
        "echo ===DF===; df -h / /overlay; echo ===SELFTEST===; zwrt-ppu-selftest --quick 2>&1 || true",
        timeout=60.0,
        bind_ip=bind_ip,
    )
    print(r.stdout.decode(errors="replace"))


MENU_BANNER = """\
============================================================
  ZTE ZXHN G7615AV5  ZWRT + ZTE-BootWeb 一键免拆备份与刷机工具
============================================================

[刷前必做前提]
 1. 已拔掉光猫光纤，网线直连电脑与光猫千兆 LAN2 / LAN3 / LAN4 口
    （注意：BootWeb 恢复台与内存引导阶段请勿插 2.5G 口，建议插 LAN3/LAN4）
 2. 电脑直连网卡（如 以太网 2）物理 MAC 已改为 000729553557（中兴 webFac 开 Telnet 校验要求）
 3. 必须先给直连网卡设置静态 IP：
    IP: 192.168.1.100 / 掩码: 255.255.255.0 / 网关: 192.168.1.1
    （若同局域网其他网卡下已有 192.168.1.1，可留空网关避免默认路由冲突）
 4. 全程采用“电脑主动出站直推”传输机制，免受 Windows 防火墙入站拦截；刷写期间切勿断电或拔网线！
"""


def select_interactive_mode(bootweb_only_preset: bool, legacy_preset: bool) -> tuple[bool, bool]:
    if bootweb_only_preset:
        print("当前入口：[仅刷入 ZTE-BootWeb 网页版 U-Boot 恢复台]")
        print("确认以上前提已完成，按回车键开始备份并刷入 BootWeb 恢复台 (Ctrl+C 取消): ", end="", flush=True)
        try:
            input()
        except EOFError:
            pass
        return True, False

    if legacy_preset:
        print("当前入口：[传统两阶段 initramfs 直刷模式]")
        print("确认以上前提已完成，按回车键开始 (Ctrl+C 取消): ", end="", flush=True)
        try:
            input()
        except EOFError:
            pass
        return False, True

    print("请选择刷机模式：")
    print("  [1] BootWeb 全自动刷机（实验性）：")
    print("      全分区备份 -> 刷入 ZTE-BootWeb 网页恢复台 -> 自动重建 185 MiB UBI 并刷入高大全固件")
    print("      （只读保留原厂主系统 kernel1，可用 zte-boot bootweb 随时进恢复台 / 一键回原厂）")
    print("  [2] 仅刷入 ZTE-BootWeb 网页恢复台（实验性；不自动刷系统，完成后打开 http://192.168.1.1/ 网页自选固件）")
    print("  [3] 传统两阶段 initramfs 直刷模式（推荐，默认）：")
    print("      全分区备份 -> 覆盖 kernel1 为 16M kernel + 217M UBI 并刷入固件，不安装 BootWeb")
    print("\n  BootWeb（[1]/[2]）为实验性：按键进恢复台目前不可用，BootWeb 布局尚未经过完整验收。")
    print("\n输入序号 [1/2/3]（直接按回车默认选 3，Ctrl+C 取消）: ", end="", flush=True)
    try:
        choice = input().strip()
    except EOFError:
        choice = "3"
    if choice == "1":
        return False, False
    if choice == "2":
        return True, False
    if choice in ("", "3"):
        return False, True
    raise ValueError(f"无效选项: {choice!r}（请输入 1、2 或 3）")


def main():
    parser = argparse.ArgumentParser(description="G7615AV5 Automated ZTE-BootWeb & ZWRT Flasher")
    parser.add_argument("--ip", default="192.168.1.1")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--web-user", default="CMCCAdmin")
    parser.add_argument("--web-pass", default="aDm8H%MdA")
    parser.add_argument("--telnet-user", default="")
    parser.add_argument("--telnet-pass", default="")
    parser.add_argument("--zteonu", default=str(REPO_ROOT / "tools" / "zteOnu.exe"))
    parser.add_argument("--mtd-flash", default=str(REPO_ROOT / "tools" / "mtd_flash_aarch64"))
    parser.add_argument("--bootweb-uimage", default=str(REPO_ROOT / "tools" / "bootweb-g7615av5.uImage"))
    parser.add_argument("--bootweb-ctl", default=str(REPO_ROOT / "tools" / "zx_bootweb_ctl"))
    parser.add_argument("--zx-recv", default=str(REPO_ROOT / "tools" / "zx_recv.b64"))
    parser.add_argument("--fw-dir", default=str(REPO_ROOT / "firmware"))
    parser.add_argument("--edition", choices=["full", "lite"], default="full", help="Firmware edition: full = FTTR master / main router, lite = FTTR slave")
    parser.add_argument("--backup-dir", default="", help="Existing verified backup dir (if empty, runs mandatory backup first)")
    parser.add_argument("--skip-backup", action="store_true", help="Skip Stage 0 backup (only recommended if you already backed up)")
    parser.add_argument("--out-root", default=str(REPO_ROOT / "backups"), help="Root dir for automatic Stage 0 backup")
    parser.add_argument("--tftp-port", type=int, default=6970)
    parser.add_argument("--bind-ip", default="", help="Local IP to bind HTTP/SSH/TCP (auto-detected if omitted or absent)")
    parser.add_argument("--bootweb-only", action="store_true", help="Only install ZTE-BootWeb and open http://192.168.1.1/ in browser")
    parser.add_argument("--force-rebuild-ubi", action="store_true", help="Force /api/rebuild_ubi in BootWeb even if ubi_ready is true")
    parser.add_argument("--legacy-initramfs", action="store_true", help="Use legacy 2-stage initramfs -> 217 MiB UBI flow instead of BootWeb")
    parser.add_argument("--stage2-only", action="store_true", help="Skip Stage 0/1 (device already booted into BootWeb or ZWRT initramfs)")
    parser.add_argument("--menu", action="store_true", help="Show interactive Chinese checklist & mode selection")
    parser.add_argument(
        "--allow-unverified-boot",
        action="store_true",
        help="Do not ask for confirmation when the BOOT (U-Boot) version in the mtd1 backup is not a verified one",
    )
    args = parser.parse_args()

    bootweb_only = args.bootweb_only
    use_legacy = args.legacy_initramfs

    if args.menu:
        print(MENU_BANNER)
        bootweb_only, use_legacy = select_interactive_mode(bootweb_only, use_legacy)
        print()

    local_ip = resolve_bind_ip(args.bind_ip, args.ip)
    print(f"[+] Local bind IP: {local_ip}")

    fw_dir = Path(args.fw_dir)
    edition_dirs = [fw_dir / "lite"] if args.edition == "lite" else [fw_dir, fw_dir / "full"]
    sysupgrade_candidates = sorted(
        p for d in edition_dirs for p in d.glob("*g7615av5*squashfs-sysupgrade.bin")
    )
    initramfs_candidates = sorted(
        list(fw_dir.glob("*g7615av5*initramfs*.itb"))
        + list((fw_dir / "transit").glob("*g7615av5*initramfs*.itb"))
        + list((fw_dir / "lite").glob("*g7615av5*initramfs*.itb"))
    )

    if not bootweb_only:
        if not sysupgrade_candidates:
            raise FileNotFoundError(f"Missing *g7615av5*squashfs-sysupgrade.bin in {edition_dirs[0]}")
        sysupgrade_path = sysupgrade_candidates[-1]
        print(f"[+] Selected edition: {args.edition.upper()}")
        print(f"[+] Sysupgrade: {sysupgrade_path.name} ({sysupgrade_path.stat().st_size} bytes, {sysupgrade_path.stat().st_size/1048576:.2f} MiB)")
    else:
        sysupgrade_path = sysupgrade_candidates[-1] if sysupgrade_candidates else None

    if use_legacy:
        if not initramfs_candidates:
            raise FileNotFoundError(f"Missing *g7615av5*initramfs*.itb in {fw_dir} for --legacy-initramfs mode")
        run_legacy_initramfs_flow(args, local_ip, initramfs_candidates[-1], sysupgrade_path)
        verify_permanent_zwrt(args.ip, bind_ip=local_ip)
        print("\n[SUCCESS] ZTE ZXHN G7615AV5 flashed to ZWRT (legacy 217 MiB layout)! Web UI: http://192.168.1.1 (root / no password)")
        if args.menu:
            print(f"\n[完成] 本台 G7615AV5 已刷入 ZWRT {EDITION_NAMES[args.edition]}！管理地址: http://192.168.1.1")
        return

    # === Default ZTE-BootWeb Workflow ===
    print(f"[+] BootWeb   : {Path(args.bootweb_uimage).name} ({Path(args.bootweb_uimage).stat().st_size} bytes)")

    existing_bw = probe_bootweb_info(args.ip, bind_ip=local_ip, timeout=2.0)
    if existing_bw is not None:
        print(
            f"[+] Device is ALREADY in ZTE BootWeb recovery console! "
            f"(model={existing_bw.get('model')}, version={existing_bw.get('version')}, ubi_ready={existing_bw.get('ubi_ready')})"
        )
        if not bootweb_only and not args.stage2_only and not args.backup_dir and not args.skip_backup:
            backup_via_bootweb_http(args.ip, existing_bw, Path(args.out_root), bind_ip=local_ip)
    elif not args.stage2_only:
        t_user, t_pass = args.telnet_user, args.telnet_pass
        if not t_user:
            t_user, t_pass = open_telnet_via_zteonu(
                Path(args.zteonu), args.ip, args.http_port, args.web_user, args.web_pass
            )

        backup_dir = Path(args.backup_dir) if args.backup_dir else None
        if not args.backup_dir and not args.skip_backup:
            print("\n=== [Stage 0] Running mandatory full MTD backup first ===")
            backup_started = time.time()
            subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "backup_all_mtd.py"),
                    "--ip", args.ip,
                    "--telnet-user", t_user,
                    "--telnet-pass", t_pass,
                    "--out-root", args.out_root,
                    "--bind-ip", local_ip,
                ],
                check=True,
            )
            backup_dir = find_new_backup_dir(Path(args.out_root), backup_started)

        confirm_boot_version(backup_dir, allow_unverified=args.allow_unverified_boot)
        install_bootweb_over_telnet(
            args.ip,
            t_user,
            t_pass,
            Path(args.zx_recv),
            Path(args.bootweb_ctl),
            Path(args.bootweb_uimage),
            bind_ip=local_ip,
        )
        time.sleep(10.0)

    if bootweb_only:
        wait_for_bootweb_after_install(args.ip, timeout=75.0, bind_ip=local_ip)
        url = f"http://{args.ip}/"
        print(f"\n[SUCCESS] ZTE BootWeb recovery console is ready at: {url}")
        if sysupgrade_path:
            print(f"[*] In the web UI: 1) Click '重建 UBI' (first time only) -> 2) Select {sysupgrade_path} -> 3) Click '上传并刷入固件' -> 4) Click '立即重启设备'")
        try:
            webbrowser.open(url)
        except Exception:
            pass
        if args.menu:
            print(f"\n[完成] BootWeb 网页恢复控制台已就绪并尝试自动打开浏览器：{url}")
        return

    flash_zwrt_via_bootweb(args.ip, sysupgrade_path, bind_ip=local_ip, force_rebuild_ubi=args.force_rebuild_ubi)
    verify_permanent_zwrt(args.ip, bind_ip=local_ip)

    print("\n[SUCCESS] ZTE ZXHN G7615AV5 flashed to ZWRT via ZTE-BootWeb! Web UI: http://192.168.1.1 (root / no password)")
    print("          Recovery Console: run 'zte-boot bootweb && reboot' in SSH (the button entry does not work yet).")
    if args.menu:
        print(f"\n[完成] 本台 G7615AV5 已通过 ZTE-BootWeb 成功刷入 ZWRT {EDITION_NAMES[args.edition]}！管理地址: http://192.168.1.1")
        print("       日后在 SSH 执行 zte-boot bootweb && reboot 即可回到 BootWeb 恢复台（按键进恢复台目前不可用）。")


if __name__ == "__main__":
    menu = "--menu" in sys.argv[1:]
    try:
        main()
    except BootWebTimeout:
        print("\n[错误] 流程未完成：BootWeb 没有上线，诊断结果见上方。")
        sys.exit(1)
    except UserAbort as e:
        print(f"\n[已取消] {e}")
        sys.exit(1)
    except (Exception, KeyboardInterrupt):
        if not menu:
            raise
        traceback.print_exc()
        print("\n[错误] 流程未完成，请检查上方报错信息。")
        sys.exit(1)
