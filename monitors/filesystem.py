"""
Filesystem Monitor
Scans common malware drop zones for suspicious executables and hidden folders.
"""

import os
import sys
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import add_detection, is_whitelisted, get_baseline, set_baseline
from classifier import classify

SCAN_DIRS = [
    os.path.expandvars(r"%TEMP%"),
    os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
    os.path.expandvars(r"%APPDATA%"),          # root only (1 level)
    os.path.expandvars(r"%LOCALAPPDATA%"),     # root only
    os.path.expandvars(r"%USERPROFILE%\AppData\LocalLow"),
]

SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".cmd", ".scr", ".pif", ".hta"}

DOT_FOLDER = re.compile(r"^\.")
HEX_FOLDER = re.compile(r"^[A-Fa-f0-9]{8,}$")

KNOWN_SAFE_NAMES = {
    # Common legit files in AppData
    "update.exe", "squirrel.exe", "discord.exe", "spotify.exe",
    "onedrive.exe", "protonvpn.exe", "steam.exe", "epicgameslauncher.exe",
    "voicemod.exe", "anydesk.exe", "brave.exe", "cursor.exe",
}


def _scan_dir_shallow(dirpath):
    """Scan a directory one level deep for suspicious files."""
    findings = []
    try:
        for entry in os.scandir(dirpath):
            if entry.is_file(follow_symlinks=False):
                ext = os.path.splitext(entry.name)[1].lower()
                if ext in SUSPICIOUS_EXTENSIONS:
                    if entry.name.lower() not in KNOWN_SAFE_NAMES:
                        findings.append(("file", entry.path))
            elif entry.is_dir(follow_symlinks=False):
                name = entry.name
                if DOT_FOLDER.match(name) or HEX_FOLDER.match(name):
                    findings.append(("suspicious_folder", entry.path))
    except PermissionError:
        pass
    return findings


def run_once(new_detection_cb=None):
    for scan_dir in SCAN_DIRS:
        if not os.path.isdir(scan_dir):
            continue
        findings = _scan_dir_shallow(scan_dir)
        for kind, path in findings:
            wl_key = f"fs:{path.lower()}"
            if is_whitelisted(wl_key):
                continue

            # Skip if we've seen it before and it wasn't flagged
            cache_key = f"seen:{path.lower()}"
            if get_baseline("filesystem", cache_key):
                continue

            name = os.path.basename(path)
            detail = f"Type: {kind} | Path: {path}"
            result = classify(name, detail, path, monitor="filesystem")

            # Mark as seen regardless so we don't re-scan same file every cycle
            set_baseline("filesystem", cache_key, "1")

            if result["score"] < 15:
                continue

            reason = "; ".join(result["reasons"]) if result["reasons"] else f"Suspicious {kind} in monitored directory"
            det_id = add_detection(
                monitor="Filesystem",
                name=name,
                detail=detail,
                score=result["score"],
                severity=result["severity"],
                reason=reason,
            )
            if det_id and new_detection_cb:
                new_detection_cb({
                    "id": det_id, "monitor": "Filesystem", "name": name,
                    "detail": detail, "score": result["score"],
                    "severity": result["severity"], "reason": reason,
                })
