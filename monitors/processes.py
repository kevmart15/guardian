"""
Process Monitor
Flags processes running from suspicious locations or spoofing system process names.
"""

import os
import sys
import psutil

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import add_detection, is_whitelisted
from classifier import classify

SUSPICIOUS_PATH_FRAGMENTS = [
    os.environ.get("TEMP", "").lower(),
    os.path.expandvars(r"%localappdata%\temp").lower(),
    "appdata\\locallow",
    "appdata\\local\\temp",
]

# Known legit process paths (skip these)
KNOWN_SAFE_FRAGMENTS = [
    "windows\\system32", "windows\\syswow64", "program files",
    "program files (x86)", "steam\\steamapps", "epic games",
    "riotgames", "battlenet", "discord\\app-",
    "google\\chrome", "brave-browser", "microsoft\\edge",
    "spotify", "onedrive", "proton", "voicemod",
]


def run_once(new_detection_cb=None):
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            exe = proc.info.get("exe") or ""
            name = proc.info.get("name") or ""
            if not exe:
                continue

            exe_lower = exe.lower()

            # Skip obviously safe paths
            if any(safe in exe_lower for safe in KNOWN_SAFE_FRAGMENTS):
                continue

            wl_key = f"process:{exe_lower}"
            if is_whitelisted(wl_key):
                continue

            detail = f"PID: {proc.pid} | Path: {exe}"
            result = classify(name, detail, exe, monitor="processes")

            if result["score"] < 20:
                continue

            reason = "; ".join(result["reasons"]) if result["reasons"] else "Suspicious process location"
            det_id = add_detection(
                monitor="Process",
                name=name,
                detail=detail,
                score=result["score"],
                severity=result["severity"],
                reason=reason,
            )
            if det_id and new_detection_cb:
                new_detection_cb({
                    "id": det_id, "monitor": "Process", "name": name,
                    "detail": detail, "score": result["score"],
                    "severity": result["severity"], "reason": reason,
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
