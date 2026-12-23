#!/usr/bin/env python3
"""
SentinelPulse Lightweight Linux Monitoring & Security Agent
Target overhead: < 1% CPU, < 30 MB RAM (Pure Python 3 Standard Library)

Collects:
  - Infrastructure Health: CPU %, Load Average, RAM/Swap, Disk /, Systemd services
  - Security Pulse: SSH brute-force attempts (auth.log / journalctl), Fail2ban/CrowdSec
    banned IP counts, UFW firewall status, listening TCP/UDP ports (ss -tulpn),
    and SHA-256 File Integrity Monitoring (FIM).
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

AGENT_VERSION = "1.0.0"
DEFAULT_CONFIG_PATH = "/etc/sentinelpulse/agent.json"
DEFAULT_STATE_DIR = "/var/lib/sentinelpulse"
DEFAULT_SERVICES = ["ssh", "nginx", "postgresql", "docker", "cloudflared"]
DEFAULT_WATCHED_FILES = ["/etc/passwd", "/etc/ssh/sshd_config"]

# Regex patterns for OpenSSH failed authentication events
SSH_FAIL_PATTERNS = [
    re.compile(
        r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    ),
    re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"),
    re.compile(r"authentication failure;.*rhost=(?P<ip>[0-9a-fA-F:.]+)(?:\s+user=(?P<user>\S+))?"),
    re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+) port \d+ \[preauth\]"),
]

SYSLOG_ISO_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+")
SYSLOG_BSD_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+")
MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def load_config(config_path: str) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "api_url": os.environ.get("SENTINELPULSE_API_URL", "").strip(),
        "api_key": os.environ.get("SENTINELPULSE_API_KEY", "").strip(),
        "services": DEFAULT_SERVICES,
        "watched_files": DEFAULT_WATCHED_FILES,
        "auth_log_path": os.environ.get("SENTINELPULSE_AUTH_LOG", "/var/log/auth.log"),
        "state_dir": os.environ.get("SENTINELPULSE_STATE_DIR", DEFAULT_STATE_DIR),
        "verify_tls": os.environ.get("SENTINELPULSE_VERIFY_TLS", "true").lower() != "false",
        "timeout_seconds": 10,
    }

    path = Path(config_path)
    if path.is_file():
        with path.open("r", encoding="utf-8") as fh:
            file_cfg = json.load(fh)
            if isinstance(file_cfg, dict):
                cfg.update({k: v for k, v in file_cfg.items() if v is not None})

    if os.environ.get("SENTINELPULSE_SERVICES"):
        cfg["services"] = [
            s.strip() for s in os.environ["SENTINELPULSE_SERVICES"].split(",") if s.strip()
        ]
    if os.environ.get("SENTINELPULSE_WATCH_FILES"):
        cfg["watched_files"] = [
            f.strip() for f in os.environ["SENTINELPULSE_WATCH_FILES"].split(",") if f.strip()
        ]

    return cfg


def run_cmd(args: list[str], timeout: float = 3.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError, OSError):
        return 1, ""


def read_cpu_times(proc_stat_path: str = "/proc/stat") -> tuple[int, int]:
    """Returns (idle_ticks, total_ticks) from /proc/stat."""
    try:
        with open(proc_stat_path, "r", encoding="utf-8") as fh:
            first_line = fh.readline()
        parts = first_line.split()
        if not parts or parts[0] != "cpu":
            return 0, 0
        values = [int(x) for x in parts[1:]]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)
        return idle, total
    except (OSError, ValueError):
        return 0, 0


def measure_cpu_usage(sample_interval: float = 0.25, proc_stat_path: str = "/proc/stat") -> float:
    idle1, total1 = read_cpu_times(proc_stat_path)
    if total1 == 0:
        return 0.0
    time.sleep(sample_interval)
    idle2, total2 = read_cpu_times(proc_stat_path)
    total_delta = total2 - total1
    idle_delta = idle2 - idle1
    if total_delta <= 0:
        return 0.0
    usage = (1.0 - (idle_delta / total_delta)) * 100.0
    return round(max(0.0, min(100.0, usage)), 2)


def parse_meminfo(content: str) -> dict[str, float]:
    info: dict[str, int] = {}
    for line in content.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        tokens = rest.strip().split()
        if tokens and tokens[0].isdigit():
            info[key.strip()] = int(tokens[0])  # in kB

    mem_total_kb = info.get("MemTotal", 0)
    if "MemAvailable" in info:
        mem_avail_kb = info["MemAvailable"]
    else:
        mem_avail_kb = info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0)

    mem_used_kb = max(0, mem_total_kb - mem_avail_kb)
    ram_pct = round((mem_used_kb / mem_total_kb) * 100.0, 2) if mem_total_kb > 0 else 0.0

    swap_total_kb = info.get("SwapTotal", 0)
    swap_free_kb = info.get("SwapFree", 0)
    swap_used_kb = max(0, swap_total_kb - swap_free_kb)
    swap_pct = round((swap_used_kb / swap_total_kb) * 100.0, 2) if swap_total_kb > 0 else 0.0

    return {
        "ram_usage": ram_pct,
        "ram_total_mb": round(mem_total_kb / 1024.0, 1),
        "ram_used_mb": round(mem_used_kb / 1024.0, 1),
        "swap_usage": swap_pct,
        "swap_total_mb": round(swap_total_kb / 1024.0, 1),
        "swap_used_mb": round(swap_used_kb / 1024.0, 1),
    }


def collect_memory(meminfo_path: str = "/proc/meminfo") -> dict[str, float]:
    try:
        with open(meminfo_path, "r", encoding="utf-8") as fh:
            return parse_meminfo(fh.read())
    except OSError:
        return {
            "ram_usage": 0.0,
            "ram_total_mb": 0.0,
            "ram_used_mb": 0.0,
            "swap_usage": 0.0,
            "swap_total_mb": 0.0,
            "swap_used_mb": 0.0,
        }


def collect_disk(mount_point: str = "/") -> dict[str, float]:
    try:
        st = os.statvfs(mount_point)
        total = st.f_blocks * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        used = max(0, total - (st.f_bfree * st.f_frsize))
        denom = used + avail
        pct = round((used / denom) * 100.0, 2) if denom > 0 else 0.0
        return {
            "disk_usage": pct,
            "disk_total_gb": round(total / (1024 ** 3), 2),
            "disk_used_gb": round(used / (1024 ** 3), 2),
        }
    except OSError:
        return {"disk_usage": 0.0, "disk_total_gb": 0.0, "disk_used_gb": 0.0}


def collect_load_average() -> str:
    try:
        l1, l5, l15 = os.getloadavg()
        return f"{l1:.2f}, {l5:.2f}, {l15:.2f}"
    except OSError:
        return "0.00, 0.00, 0.00"


def check_service_status(service: str) -> str:
    candidates = [service]
    if service == "ssh":
        candidates.append("sshd")
    elif service == "sshd":
        candidates.append("ssh")

    last_status = "unknown"
    for candidate in candidates:
        rc, out = run_cmd(["systemctl", "is-active", candidate], timeout=2.0)
        status = out.strip().splitlines()[0].strip() if out.strip() else "unknown"
        if rc == 0 or status == "active":
            return "active"
        if status in ("inactive", "failed", "activating", "deactivating"):
            last_status = status
    return last_status


def collect_services(services: list[str]) -> dict[str, str]:
    return {svc: check_service_status(svc) for svc in services}


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _parse_log_timestamp(line: str, now: datetime) -> datetime | None:
    iso_match = SYSLOG_ISO_RE.match(line)
    if iso_match:
        raw = iso_match.group("ts")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(raw)
        except ValueError:
            return None

    bsd_match = SYSLOG_BSD_RE.match(line)
    if bsd_match:
        month = MONTH_MAP.get(bsd_match.group("mon"))
        if not month:
            return None
        day = int(bsd_match.group("day"))
        hh, mm, ss = (int(p) for p in bsd_match.group("time").split(":"))
        local_tz = now.tzinfo or timezone.utc
        try:
            dt = datetime(now.year, month, day, hh, mm, ss, tzinfo=local_tz)
            if dt > now + timedelta(days=1):
                dt = dt.replace(year=now.year - 1)
            return dt
        except ValueError:
            return None

    return None


def parse_ssh_failures(
    lines: list[str],
    now: datetime | None = None,
    window_seconds: int = 60,
    enforce_timestamp: bool = True,
) -> dict[str, Any]:
    ref_now = now or datetime.now().astimezone()
    cutoff = ref_now - timedelta(seconds=window_seconds)

    total_failed = 0
    ip_counter: Counter[str] = Counter()
    user_counter: Counter[str] = Counter()

    for line in lines:
        if "ssh" not in line.lower() and enforce_timestamp:
            continue
        if enforce_timestamp:
            ts = _parse_log_timestamp(line, ref_now)
            if ts is not None:
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=ref_now.tzinfo)
                if ts < cutoff or ts > ref_now + timedelta(seconds=5):
                    continue

        for pattern in SSH_FAIL_PATTERNS:
            match = pattern.search(line)
            if match:
                groups = match.groupdict()
                ip = groups.get("ip", "")
                user = groups.get("user") or "unknown"
                if _is_valid_ip(ip):
                    total_failed += 1
                    ip_counter[ip] += 1
                    user_counter[user] += 1
                break

    return {
        "failed_ssh_last_min": total_failed,
        "top_attacker_ips": [ip for ip, _ in ip_counter.most_common(10)],
        "attempted_usernames": [u for u, _ in user_counter.most_common(10)],
    }


def collect_ssh_bruteforce(auth_log_path: str) -> dict[str, Any]:
    now = datetime.now().astimezone()
    for candidate in (auth_log_path, "/var/log/secure"):
        path = Path(candidate)
        if path.is_file() and os.access(path, os.R_OK):
            try:
                # Read only the tail (last 256 KB) to stay fast and low-memory
                with path.open("rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - 262144), os.SEEK_SET)
                    tail = fh.read().decode("utf-8", errors="replace")
                return parse_ssh_failures(tail.splitlines(), now=now, window_seconds=60, enforce_timestamp=True)
            except OSError:
                pass

    # Fallback to systemd journalctl on modern Ubuntu/Debian without rsyslog auth.log
    rc, out = run_cmd(
        ["journalctl", "-u", "ssh", "-u", "sshd", "--since", "1 minute ago", "--no-pager", "-o", "short-iso"],
        timeout=3.0,
    )
    if rc == 0 and out:
        return parse_ssh_failures(out.splitlines(), now=now, window_seconds=65, enforce_timestamp=False)

    return {
        "failed_ssh_last_min": 0,
        "top_attacker_ips": [],
        "attempted_usernames": [],
    }


def parse_fail2ban_output(output: str) -> int:
    match = re.search(r"Currently banned:\s*(\d+)", output)
    return int(match.group(1)) if match else 0


def collect_firewall_and_bans() -> dict[str, Any]:
    banned_total = 0
    rc, status_out = run_cmd(["fail2ban-client", "status"], timeout=2.5)
    if rc == 0 and "Jail list:" in status_out:
        jail_line = status_out.split("Jail list:", 1)[1].splitlines()[0]
        jails = [j.strip() for j in jail_line.split(",") if j.strip()]
        for jail in jails:
            j_rc, j_out = run_cmd(["fail2ban-client", "status", jail], timeout=2.0)
            if j_rc == 0:
                banned_total += parse_fail2ban_output(j_out)
    else:
        # Also check CrowdSec active decisions if installed
        cs_rc, cs_out = run_cmd(["cscli", "decisions", "list", "-o", "json"], timeout=2.5)
        if cs_rc == 0 and cs_out.strip().startswith("["):
            try:
                decisions = json.loads(cs_out)
                if isinstance(decisions, list):
                    banned_total = len(decisions)
            except json.JSONDecodeError:
                pass

    ufw_status = "unknown"
    u_rc, u_out = run_cmd(["ufw", "status"], timeout=2.0)
    if u_rc == 0:
        lower = u_out.lower()
        if "status: active" in lower:
            ufw_status = "active"
        elif "status: inactive" in lower:
            ufw_status = "inactive"

    return {
        "fail2ban_banned_count": banned_total,
        "ufw_status": ufw_status,
    }


def parse_ss_listening_ports(ss_output: str) -> list[int]:
    ports: set[int] = set()
    for line in ss_output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Netid") or stripped.startswith("State"):
            continue
        cols = stripped.split()
        if len(cols) < 5:
            continue
        netid = cols[0].lower()
        state = cols[1].upper()
        if netid.startswith("tcp") and state != "LISTEN":
            continue
        if netid.startswith("udp") and state not in ("UNCONN", "LISTEN"):
            continue
        local_addr = cols[4]
        # Skip loopback-only bindings (127.0.0.1 / ::1 / 127.0.0.53%lo) only?
        # Wait: PRD ss -tulpn baseline tracks all listening ports (e.g. [22, 80, 443]),
        # let's ignore strictly internal DNS stub 127.0.0.53:53 if desired, or keep standard non-loopback + ssh/db?
        # Wait: many services listen on 0.0.0.0, [::], or *; internal-only 127.0.0.53 is systemd-resolved.
        if local_addr.startswith("127.") or local_addr.startswith("[::1]"):
            continue
        if ":" in local_addr:
            port_str = local_addr.rsplit(":", 1)[1]
            if port_str.isdigit():
                port = int(port_str)
                if 1 <= port <= 65535:
                    ports.add(port)
    return sorted(ports)


def collect_open_ports() -> list[int]:
    rc, out = run_cmd(["ss", "-tulpn"], timeout=2.5)
    if rc == 0 and out:
        return parse_ss_listening_ports(out)
    return []


def parse_proc_net_dev(content: str) -> dict[str, dict[str, int]]:
    """Parse /proc/net/dev into per-interface byte/packet/error counters."""
    interfaces: dict[str, dict[str, int]] = {}
    for line in content.splitlines()[2:]:
        if ":" not in line:
            continue
        iface_raw, stats_raw = line.split(":", 1)
        iface = iface_raw.strip()
        if not iface or iface == "lo":
            continue
        cols = stats_raw.split()
        if len(cols) < 12:
            continue
        try:
            interfaces[iface] = {
                "rx_bytes": int(cols[0]),
                "rx_packets": int(cols[1]),
                "rx_errors": int(cols[2]),
                "rx_dropped": int(cols[3]),
                "tx_bytes": int(cols[8]),
                "tx_packets": int(cols[9]),
                "tx_errors": int(cols[10]),
                "tx_dropped": int(cols[11]),
            }
        except ValueError:
            continue
    return interfaces


def collect_network_interfaces(
    state_dir: str,
    proc_net_dev_path: str = "/proc/net/dev",
) -> dict[str, Any]:
    try:
        with open(proc_net_dev_path, "r", encoding="utf-8") as fh:
            now_ts = time.time()
            curr = parse_proc_net_dev(fh.read())
    except OSError:
        return {"rx_kbps": 0.0, "tx_kbps": 0.0, "errors": 0, "interfaces": []}

    state_path = Path(state_dir)
    counter_file = state_path / "net_counters.json"
    prev_ts: float | None = None
    prev_data: dict[str, dict[str, int]] = {}

    if counter_file.is_file():
        try:
            with counter_file.open("r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict) and isinstance(loaded.get("interfaces"), dict):
                    prev_ts = float(loaded.get("ts", 0))
                    prev_data = loaded["interfaces"]
        except (OSError, json.JSONDecodeError, ValueError):
            prev_ts = None

    if prev_ts is None or now_ts <= prev_ts or (now_ts - prev_ts) > 600:
        # First run or stale state: do a quick 0.25s delta sample
        time.sleep(0.25)
        try:
            with open(proc_net_dev_path, "r", encoding="utf-8") as fh:
                prev_ts = now_ts
                prev_data = curr
                now_ts = time.time()
                curr = parse_proc_net_dev(fh.read())
        except OSError:
            pass

    try:
        state_path.mkdir(parents=True, exist_ok=True)
        with counter_file.open("w", encoding="utf-8") as fh:
            json.dump({"ts": now_ts, "interfaces": curr}, fh)
    except OSError:
        pass

    elapsed = max(0.1, now_ts - (prev_ts or now_ts))
    total_rx_kbps = 0.0
    total_tx_kbps = 0.0
    total_errors = 0
    iface_list: list[dict[str, Any]] = []

    for iface, stats in sorted(curr.items()):
        prev = prev_data.get(iface)
        rx_delta = max(0, stats["rx_bytes"] - prev["rx_bytes"]) if prev else 0
        tx_delta = max(0, stats["tx_bytes"] - prev["tx_bytes"]) if prev else 0
        rx_kbps = round((rx_delta * 8.0) / (elapsed * 1000.0), 2)
        tx_kbps = round((tx_delta * 8.0) / (elapsed * 1000.0), 2)
        errors = stats["rx_errors"] + stats["tx_errors"] + stats["rx_dropped"] + stats["tx_dropped"]

        total_rx_kbps += rx_kbps
        total_tx_kbps += tx_kbps
        total_errors += errors
        iface_list.append({
            "name": iface,
            "rx_kbps": rx_kbps,
            "tx_kbps": tx_kbps,
            "rx_bytes": stats["rx_bytes"],
            "tx_bytes": stats["tx_bytes"],
            "errors": errors,
        })

    return {
        "rx_kbps": round(total_rx_kbps, 2),
        "tx_kbps": round(total_tx_kbps, 2),
        "errors": total_errors,
        "interfaces": iface_list,
    }


def parse_ss_tcp_states(output: str) -> dict[str, int]:
    counts = {"established": 0, "time_wait": 0, "syn_recv": 0, "listen": 0}
    for line in output.splitlines():
        cols = line.strip().split()
        if not cols:
            continue
        state = cols[0].upper()
        if state == "ESTAB":
            counts["established"] += 1
        elif state == "TIME-WAIT":
            counts["time_wait"] += 1
        elif state == "SYN-RECV":
            counts["syn_recv"] += 1
        elif state == "LISTEN":
            counts["listen"] += 1
    return counts


def collect_tcp_states() -> dict[str, int]:
    rc, out = run_cmd(["ss", "-tan"], timeout=2.0)
    if rc == 0 and out:
        return parse_ss_tcp_states(out)
    return {"established": 0, "time_wait": 0, "syn_recv": 0, "listen": 0}


def parse_docker_stats(ps_output: str, stats_output: str) -> list[dict[str, Any]]:
    stats_map: dict[str, dict[str, str]] = {}
    for line in stats_output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            name = str(item.get("Name", "")).lstrip("/")
            if name:
                stats_map[name] = {
                    "cpu_pct": str(item.get("CPUPerc", "0.00%")),
                    "mem_usage": str(item.get("MemUsage", "0B / 0B")),
                    "mem_pct": str(item.get("MemPerc", "0.00%")),
                }
        except json.JSONDecodeError:
            continue

    containers: list[dict[str, Any]] = []
    for line in ps_output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            name = str(item.get("Names", "")).lstrip("/")
            if not name:
                continue
            stat = stats_map.get(name, {})
            containers.append({
                "id": str(item.get("ID", ""))[:12],
                "name": name,
                "image": str(item.get("Image", "")),
                "state": str(item.get("State", "unknown")).lower(),
                "status": str(item.get("Status", "")),
                "cpu_pct": stat.get("cpu_pct", "0.00%"),
                "mem_usage": stat.get("mem_usage", "—"),
                "mem_pct": stat.get("mem_pct", "0.00%"),
            })
        except json.JSONDecodeError:
            continue
    return containers[:25]


def collect_docker_containers() -> list[dict[str, Any]]:
    ps_rc, ps_out = run_cmd(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=3.0)
    if ps_rc != 0 or not ps_out.strip():
        return []
    st_rc, st_out = run_cmd(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=4.0)
    return parse_docker_stats(ps_out, st_out if st_rc == 0 else "")


def parse_top_processes(ps_output: str, limit: int = 5) -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    for line in ps_output.splitlines()[1:]:
        cols = line.strip().split(None, 3)
        if len(cols) < 4:
            continue
        try:
            procs.append({
                "pid": int(cols[0]),
                "cpu_pct": float(cols[1]),
                "mem_pct": float(cols[2]),
                "command": cols[3][:80],
            })
        except ValueError:
            continue
        if len(procs) >= limit:
            break
    return procs


def collect_top_processes() -> list[dict[str, Any]]:
    rc, out = run_cmd(["ps", "-eo", "pid,%cpu,%mem,comm", "--sort=-%cpu"], timeout=2.0)
    if rc == 0 and out:
        return parse_top_processes(out)
    return []


def parse_proxmox_guests(
    qemu_raw: str,
    lxc_raw: str,
    prev_counters: dict[str, dict[str, int]] | None = None,
    dt_sec: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, int]]]:
    guests: list[dict[str, Any]] = []
    next_counters: dict[str, dict[str, int]] = {}
    prev_map = prev_counters or {}

    for guest_type, raw in (("qemu", qemu_raw), ("lxc", lxc_raw)):
        if not raw.strip():
            continue
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict) or "vmid" not in item:
                continue
            vmid = int(item.get("vmid", 0))
            if vmid <= 0:
                continue
            key = f"{guest_type}-{vmid}"
            name = str(item.get("name") or f"{guest_type}-{vmid}")[:100]
            status = str(item.get("status") or "stopped").lower()
            cpu_pct = round(min(100.0, max(0.0, float(item.get("cpu") or 0.0) * 100.0)), 2)
            maxmem = int(item.get("maxmem") or 0)
            mem = int(item.get("mem") or 0)
            ram_pct = round((mem / maxmem) * 100.0, 2) if maxmem > 0 else 0.0
            maxdisk = int(item.get("maxdisk") or 0)
            disk = int(item.get("disk") or 0)
            disk_pct = round((disk / maxdisk) * 100.0, 2) if maxdisk > 0 else 0.0
            netin = int(item.get("netin") or 0)
            netout = int(item.get("netout") or 0)
            next_counters[key] = {"netin": netin, "netout": netout}

            rx_kbps = 0.0
            tx_kbps = 0.0
            if dt_sec and dt_sec > 0.5 and key in prev_map and status == "running":
                d_in = max(0, netin - int(prev_map[key].get("netin", 0)))
                d_out = max(0, netout - int(prev_map[key].get("netout", 0)))
                rx_kbps = round((d_in * 8.0) / (dt_sec * 1000.0), 2)
                tx_kbps = round((d_out * 8.0) / (dt_sec * 1000.0), 2)

            guests.append({
                "vmid": vmid,
                "type": guest_type,
                "name": name,
                "status": status,
                "cpu_usage": cpu_pct,
                "ram_usage": ram_pct,
                "disk_usage": disk_pct,
                "net_rx_kbps": rx_kbps,
                "net_tx_kbps": tx_kbps,
                "cpus": int(item.get("cpus") or 1),
                "uptime": int(item.get("uptime") or 0),
            })

    guests.sort(key=lambda g: g["vmid"])
    return guests, next_counters


def _is_usable_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.version == 4 and not addr.is_loopback and not addr.is_link_local and not addr.is_unspecified
    except ValueError:
        return False


def _extract_ip_from_pve_config(conf_path: Path) -> str | None:
    if not conf_path.is_file():
        return None
    try:
        text = conf_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    for match in re.finditer(r"(?:^|,|\s)ip=(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?", text):
        candidate = match.group(1)
        if _is_usable_ipv4(candidate):
            return candidate
    return None


def _parse_qemu_guest_agent_ips(raw: str) -> str | None:
    if not raw.strip():
        return None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None
    ifaces = payload.get("result") if isinstance(payload, dict) else payload
    if not isinstance(ifaces, list):
        return None
    for iface in ifaces:
        if not isinstance(iface, dict):
            continue
        for entry in iface.get("ip-addresses") or []:
            if not isinstance(entry, dict):
                continue
            if entry.get("ip-address-type") != "ipv4":
                continue
            candidate = str(entry.get("ip-address") or "").strip()
            if _is_usable_ipv4(candidate):
                return candidate
    return None


def _warm_local_arp_cache() -> None:
    if not shutil.which("ip"):
        return
    rc, out = run_cmd(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=2.0)
    if rc != 0:
        return
    subnets: list[ipaddress.IPv4Network] = []
    for line in out.splitlines():
        m = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", line)
        if not m:
            continue
        try:
            net = ipaddress.ip_network(m.group(1), strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen >= 22 and not net.is_loopback:
            subnets.append(net)
    if not subnets:
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for net in subnets[:3]:
            for host_ip in net.hosts():
                try:
                    sock.sendto(b"", (str(host_ip), 9))
                except OSError:
                    pass
    finally:
        sock.close()
    time.sleep(0.4)


def _collect_arp_mac_to_ip() -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not shutil.which("ip"):
        return mapping
    rc, out = run_cmd(["ip", "-4", "neigh", "show"], timeout=2.0)
    if rc != 0:
        return mapping
    for line in out.splitlines():
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+.*?\blladdr\s+([0-9a-fA-F:]{17})\b", line.strip())
        if not m:
            continue
        ip_str, mac_str = m.group(1), m.group(2).lower()
        if _is_usable_ipv4(ip_str) and mac_str not in mapping:
            mapping[mac_str] = ip_str
    return mapping


def _extract_mac_from_pve_config(conf_path: Path) -> str | None:
    if not conf_path.is_file():
        return None
    try:
        text = conf_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    m = re.search(r"(?:^|\n)net\d+:[^\n]*?\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b", text)
    return m.group(1).lower() if m else None


def _resolve_proxmox_guest_ip(
    node: str,
    guest_type: str,
    vmid: int,
    status: str,
    arp_map: dict[str, str] | None = None,
) -> str | None:
    if guest_type == "lxc":
        conf_path = Path(f"/etc/pve/lxc/{vmid}.conf")
        conf_ip = _extract_ip_from_pve_config(conf_path)
        if conf_ip:
            return conf_ip
        if status == "running" and shutil.which("pct"):
            rc, out = run_cmd(["pct", "exec", str(vmid), "--", "hostname", "-I"], timeout=1.5)
            if rc == 0:
                for token in out.split():
                    if _is_usable_ipv4(token):
                        return token
        if arp_map:
            mac = _extract_mac_from_pve_config(conf_path)
            if mac and mac in arp_map:
                return arp_map[mac]
        return None

    conf_path = Path(f"/etc/pve/qemu-server/{vmid}.conf")
    if status == "running" and shutil.which("pvesh"):
        rc, out = run_cmd(
            ["pvesh", "get", f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", "--output-format", "json"],
            timeout=1.5,
        )
        if rc == 0:
            ga_ip = _parse_qemu_guest_agent_ips(out)
            if ga_ip:
                return ga_ip

    conf_ip = _extract_ip_from_pve_config(conf_path)
    if conf_ip:
        return conf_ip

    if arp_map:
        mac = _extract_mac_from_pve_config(conf_path)
        if mac and mac in arp_map:
            return arp_map[mac]
    return None


def collect_proxmox_guests(state_dir: str) -> list[dict[str, Any]]:
    if not shutil.which("pvesh"):
        return []

    node = socket.gethostname().split(".")[0]
    rc_q, qemu_raw = run_cmd(["pvesh", "get", f"/nodes/{node}/qemu", "--output-format", "json"], timeout=4.0)
    rc_l, lxc_raw = run_cmd(["pvesh", "get", f"/nodes/{node}/lxc", "--output-format", "json"], timeout=4.0)
    if rc_q != 0 and rc_l != 0:
        return []

    state_path = Path(state_dir)
    counter_file = state_path / "pve_net_counters.json"
    ip_cache_file = state_path / "pve_guest_ips.json"
    prev_ts: float | None = None
    prev_counters: dict[str, dict[str, int]] = {}
    if counter_file.is_file():
        try:
            with counter_file.open("r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    prev_ts = float(loaded.get("ts", 0))
                    if isinstance(loaded.get("guests"), dict):
                        prev_counters = loaded["guests"]
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    ip_cache: dict[str, dict[str, Any]] = {}
    if ip_cache_file.is_file():
        try:
            with ip_cache_file.open("r", encoding="utf-8") as fh:
                loaded_ips = json.load(fh)
                if isinstance(loaded_ips, dict):
                    ip_cache = loaded_ips
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    now_ts = time.time()
    dt_sec = (now_ts - prev_ts) if prev_ts and now_ts > prev_ts else None
    guests, next_counters = parse_proxmox_guests(
        qemu_raw if rc_q == 0 else "[]",
        lxc_raw if rc_l == 0 else "[]",
        prev_counters=prev_counters,
        dt_sec=dt_sec,
    )

    ip_cache_dirty = False
    arp_map: dict[str, str] | None = None
    arp_warmed = False
    for g in guests:
        key = f"{g['type']}-{g['vmid']}"
        cached = ip_cache.get(key)
        cached_ip = cached.get("ip") if isinstance(cached, dict) else None
        cached_ts = float(cached.get("ts", 0)) if isinstance(cached, dict) else 0.0
        if isinstance(cached_ip, str) and _is_usable_ipv4(cached_ip) and (now_ts - cached_ts) < 300:
            g["ip_address"] = cached_ip
            continue
        if arp_map is None:
            arp_map = _collect_arp_mac_to_ip()
        resolved_ip = _resolve_proxmox_guest_ip(node, g["type"], g["vmid"], g["status"], arp_map=arp_map)
        if not resolved_ip and g["status"] == "running" and not arp_warmed:
            _warm_local_arp_cache()
            arp_warmed = True
            arp_map = _collect_arp_mac_to_ip()
            resolved_ip = _resolve_proxmox_guest_ip(node, g["type"], g["vmid"], g["status"], arp_map=arp_map)
        if resolved_ip:
            g["ip_address"] = resolved_ip
            ip_cache[key] = {"ip": resolved_ip, "ts": now_ts}
            ip_cache_dirty = True
        elif isinstance(cached_ip, str) and _is_usable_ipv4(cached_ip):
            g["ip_address"] = cached_ip

    try:
        state_path.mkdir(parents=True, exist_ok=True)
        with counter_file.open("w", encoding="utf-8") as fh:
            json.dump({"ts": now_ts, "guests": next_counters}, fh)
        if ip_cache_dirty:
            with ip_cache_file.open("w", encoding="utf-8") as fh:
                json.dump(ip_cache, fh)
    except OSError:
        pass

    return guests


def _is_valid_service_name(name: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,49}", name))


def execute_mitigation_command(cmd: dict[str, Any]) -> tuple[str, str]:
    cmd_type = str(cmd.get("command_type", ""))
    target = str(cmd.get("target_value", "")).strip()

    if cmd_type in ("ban_ip", "unban_ip"):
        if not _is_valid_ip(target):
            return "failed", f"Rejected invalid IP for {cmd_type}: {target}"

        if cmd_type == "ban_ip":
            rc, out = run_cmd(["fail2ban-client", "set", "sshd", "banip", target], timeout=3.0)
            if rc == 0:
                return "executed", f"fail2ban banned {target}: {out.strip()}"
            u_rc, u_out = run_cmd(["ufw", "deny", "from", target, "to", "any"], timeout=3.0)
            if u_rc == 0:
                return "executed", f"ufw denied {target}: {u_out.strip()}"
            return "failed", f"Both fail2ban and ufw failed for {target}: {out.strip() or u_out.strip()}"

        rc, out = run_cmd(["fail2ban-client", "set", "sshd", "unbanip", target], timeout=3.0)
        if rc == 0:
            return "executed", f"fail2ban unbanned {target}: {out.strip()}"
        u_rc, u_out = run_cmd(["ufw", "delete", "deny", "from", target, "to", "any"], timeout=3.0)
        if u_rc == 0:
            return "executed", f"ufw removed deny rule for {target}: {u_out.strip()}"
        return "failed", f"Unban failed for {target}: {out.strip() or u_out.strip()}"

    if cmd_type == "restart_service":
        if not _is_valid_service_name(target):
            return "failed", f"Rejected invalid service name: {target}"
        rc, out = run_cmd(["systemctl", "restart", target], timeout=10.0)
        if rc == 0:
            return "executed", f"systemctl restarted {target}"
        s_rc, s_out = run_cmd(["service", target, "restart"], timeout=10.0)
        if s_rc == 0:
            return "executed", f"service restarted {target}: {s_out.strip()}"
        return "failed", f"Failed to restart {target}: {out.strip() or s_out.strip()}"

    return "failed", f"Rejected unknown mitigation command: {cmd_type}"


def ack_command(cfg: dict[str, Any], command_id: int, status: str, output: str) -> None:
    api_url = cfg["api_url"].rstrip("/")
    base = api_url[:-len("/api/v1/agent/ingest")] if api_url.endswith("/api/v1/agent/ingest") else api_url
    endpoint = f"{base}/api/v1/agent/commands/{command_id}/ack"
    body = json.dumps({"status": status, "output": output[:1000]}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"SentinelPulse-Agent/{AGENT_VERSION}",
        },
    )
    context = ssl.create_default_context()
    if not cfg.get("verify_tls", True):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=5, context=context):
            pass
    except (urllib.error.HTTPError, urllib.error.URLError):
        pass


def compute_sha256(file_path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with file_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


def check_file_integrity(
    watched_files: list[str],
    state_dir: str,
    init_baseline: bool = False,
) -> dict[str, Any]:
    state_path = Path(state_dir)
    baseline_file = state_path / "fim_baseline.json"

    current_hashes: dict[str, str] = {}
    for raw_path in watched_files:
        p = Path(raw_path)
        if p.is_file():
            h = compute_sha256(p)
            if h is not None:
                current_hashes[raw_path] = h

    baseline: dict[str, str] = {}
    if baseline_file.is_file():
        try:
            with baseline_file.open("r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    baseline = {str(k): str(v) for k, v in loaded.items()}
        except (OSError, json.JSONDecodeError):
            baseline = {}

    modified_files: list[str] = []
    if init_baseline or not baseline:
        try:
            state_path.mkdir(parents=True, exist_ok=True)
            with baseline_file.open("w", encoding="utf-8") as fh:
                json.dump(current_hashes, fh, indent=2)
        except OSError:
            pass
    else:
        updated_baseline = dict(baseline)
        changed_baseline = False
        for file_str, digest in current_hashes.items():
            prev = baseline.get(file_str)
            if prev is None:
                updated_baseline[file_str] = digest
                changed_baseline = True
            elif prev != digest:
                modified_files.append(file_str)
        if changed_baseline:
            try:
                with baseline_file.open("w", encoding="utf-8") as fh:
                    json.dump(updated_baseline, fh, indent=2)
            except OSError:
                pass

    return {
        "modified_files": sorted(modified_files),
        "file_hashes": current_hashes,
    }


def detect_primary_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def build_payload(cfg: dict[str, Any], init_baseline: bool = False) -> dict[str, Any]:
    cpu = measure_cpu_usage()
    mem = collect_memory()
    disk = collect_disk("/")
    load_avg = collect_load_average()
    services = collect_services(cfg["services"])

    ssh_stats = collect_ssh_bruteforce(cfg["auth_log_path"])
    fw_stats = collect_firewall_and_bans()
    open_ports = collect_open_ports()
    fim_stats = check_file_integrity(
        cfg["watched_files"],
        state_dir=cfg["state_dir"],
        init_baseline=init_baseline,
    )
    net_stats = collect_network_interfaces(state_dir=cfg["state_dir"])
    tcp_stats = collect_tcp_states()
    containers = collect_docker_containers()
    top_processes = collect_top_processes()
    proxmox_guests = collect_proxmox_guests(state_dir=cfg["state_dir"])

    payload: dict[str, Any] = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "agent_version": AGENT_VERSION,
        "hostname": socket.gethostname(),
        "ip_address": detect_primary_ip(),
        "metrics": {
            "cpu_usage": cpu,
            "ram_usage": mem["ram_usage"],
            "ram_total_mb": mem["ram_total_mb"],
            "ram_used_mb": mem["ram_used_mb"],
            "swap_usage": mem["swap_usage"],
            "disk_usage": disk["disk_usage"],
            "disk_total_gb": disk["disk_total_gb"],
            "disk_used_gb": disk["disk_used_gb"],
            "load_average": load_avg,
            "services": services,
            "containers": containers,
            "top_processes": top_processes,
        },
        "network": {
            "rx_kbps": net_stats["rx_kbps"],
            "tx_kbps": net_stats["tx_kbps"],
            "errors": net_stats["errors"],
            "tcp_established": tcp_stats["established"],
            "tcp_time_wait": tcp_stats["time_wait"],
            "tcp_syn_recv": tcp_stats["syn_recv"],
            "interfaces": net_stats["interfaces"],
        },
        "security": {
            "failed_ssh_last_min": ssh_stats["failed_ssh_last_min"],
            "top_attacker_ips": ssh_stats["top_attacker_ips"],
            "attempted_usernames": ssh_stats["attempted_usernames"],
            "fail2ban_banned_count": fw_stats["fail2ban_banned_count"],
            "ufw_status": fw_stats["ufw_status"],
            "open_ports": open_ports,
            "modified_files": fim_stats["modified_files"],
            "file_hashes": fim_stats["file_hashes"],
        },
    }
    if proxmox_guests:
        payload["proxmox_guests"] = proxmox_guests
    return payload


def send_payload(cfg: dict[str, Any], payload: dict[str, Any]) -> tuple[int, str]:
    api_url = cfg["api_url"].rstrip("/")
    if not api_url.endswith("/api/v1/agent/ingest"):
        endpoint = f"{api_url}/api/v1/agent/ingest"
    else:
        endpoint = api_url

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"SentinelPulse-Agent/{AGENT_VERSION}",
        },
    )

    context = ssl.create_default_context()
    if not cfg.get("verify_tls", True):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=float(cfg.get("timeout_seconds", 10)), context=context) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        return exc.code, err_body
    except urllib.error.URLError as exc:
        return 0, str(exc.reason)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SentinelPulse Linux Server Agent")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to agent JSON configuration")
    parser.add_argument("--dry-run", action="store_true", help="Collect and print JSON payload without sending")
    parser.add_argument("--init-baseline", action="store_true", help="Initialize or reset FIM SHA-256 baseline")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    payload = build_payload(cfg, init_baseline=args.init_baseline)

    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    if args.init_baseline and not cfg.get("api_url"):
        print("FIM SHA-256 baseline initialized.")
        return 0

    if not cfg.get("api_url") or not cfg.get("api_key"):
        print(
            "Error: SENTINELPULSE_API_URL and SENTINELPULSE_API_KEY must be configured.",
            file=sys.stderr,
        )
        return 2

    status_code, response_body = send_payload(cfg, payload)
    if 200 <= status_code < 300:
        try:
            resp_json = json.loads(response_body)
            for cmd in resp_json.get("pending_commands", []):
                if isinstance(cmd, dict) and "id" in cmd:
                    cmd_status, cmd_out = execute_mitigation_command(cmd)
                    ack_command(cfg, int(cmd["id"]), cmd_status, cmd_out)
        except (json.JSONDecodeError, ValueError, TypeError):
            pass
        return 0

    print(f"SentinelPulse ingest failed (HTTP {status_code}): {response_body}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
