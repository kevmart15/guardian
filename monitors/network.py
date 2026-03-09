"""
Network Monitor
Flags suspicious outbound connections: plaintext HTTP from non-browsers,
connections from processes in suspicious paths.
"""

import os
import sys
import psutil
import socket

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import add_detection, is_whitelisted

BROWSER_NAMES = {"brave.exe", "chrome.exe", "firefox.exe", "msedge.exe", "opera.exe"}

SUSPICIOUS_PROC_PATH_FRAGMENTS = [
    "appdata\\locallow",
    "appdata\\local\\temp",
    os.environ.get("TEMP", "").lower(),
]

# Known legit destination IPs/ranges we don't care about (rough allowlist)
SKIP_REMOTE_FRAGMENTS = [
    "127.", "::1", "192.168.", "10.", "172.16.", "172.17.",  # private
]


def _reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def run_once(new_detection_cb=None):
    seen = set()
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception:
        return

    for conn in connections:
        if conn.status != psutil.CONN_ESTABLISHED:
            continue
        if not conn.raddr:
            continue

        remote_ip = conn.raddr.ip
        remote_port = conn.raddr.port

        # Skip private/loopback
        if any(remote_ip.startswith(frag) for frag in SKIP_REMOTE_FRAGMENTS):
            continue

        pid = conn.pid
        if not pid:
            continue

        try:
            proc = psutil.Process(pid)
            exe = (proc.exe() or "").lower()
            pname = (proc.name() or "").lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

        key = f"{exe}:{remote_ip}:{remote_port}"
        if key in seen:
            continue
        seen.add(key)

        wl_key = f"network:{key}"
        if is_whitelisted(wl_key):
            continue

        flags = []

        # Plaintext HTTP from non-browser
        if remote_port == 80 and pname not in BROWSER_NAMES:
            flags.append("non-browser HTTP (plaintext)")

        # Process running from suspicious path
        for frag in SUSPICIOUS_PROC_PATH_FRAGMENTS:
            if frag and frag in exe:
                flags.append(f"process in suspicious path: {exe}")
                break

        if not flags:
            continue

        rdns = _reverse_dns(remote_ip)
        detail = (
            f"Process: {exe} (PID {pid}) | "
            f"Remote: {remote_ip}:{remote_port}"
            + (f" ({rdns})" if rdns else " (no reverse DNS)")
            + f" | Flags: {', '.join(flags)}"
        )

        score = 30 + (20 if "suspicious path" in " ".join(flags) else 0)
        score += 15 if not rdns else 0
        score = min(score, 100)
        severity = "HIGH" if score >= 60 else "MEDIUM"
        reason = "; ".join(flags)

        det_id = add_detection(
            monitor="Network",
            name=f"{pname} → {remote_ip}:{remote_port}",
            detail=detail,
            score=score,
            severity=severity,
            reason=reason,
        )
        if det_id and new_detection_cb:
            new_detection_cb({
                "id": det_id, "monitor": "Network",
                "name": f"{pname} → {remote_ip}:{remote_port}",
                "detail": detail, "score": score,
                "severity": severity, "reason": reason,
            })
