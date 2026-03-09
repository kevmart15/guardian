"""
Registry Run Key Monitor
Watches HKCU and HKLM Run/RunOnce keys for new entries.
"""

import winreg
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import add_detection, is_whitelisted, get_all_baseline_keys, set_baseline
from classifier import classify

RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]

HIVE_NAMES = {
    winreg.HKEY_CURRENT_USER:  "HKCU",
    winreg.HKEY_LOCAL_MACHINE: "HKLM",
}


def _read_run_key(hive, subkey):
    entries = {}
    try:
        key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
                entries[name] = value
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except Exception:
        pass
    return entries


def run_once(new_detection_cb=None):
    baseline_keys = set(get_all_baseline_keys("registry"))
    is_first_run = len(baseline_keys) == 0

    for hive, subkey in RUN_KEYS:
        hive_name = HIVE_NAMES.get(hive, "UNKNOWN")
        entries = _read_run_key(hive, subkey)

        for name, value in entries.items():
            key = f"{hive_name}\\{subkey}\\{name}"

            if is_first_run:
                set_baseline("registry", key, value)
                continue

            if key in baseline_keys:
                continue

            if is_whitelisted(f"registry:{key}"):
                continue

            detail = f"Key: {hive_name}\\{subkey} | Value: {value}"
            result = classify(name, detail, value, monitor="registry")

            reason = "; ".join(result["reasons"]) if result["reasons"] else "New startup registry entry"
            det_id = add_detection(
                monitor="Registry Run Key",
                name=name,
                detail=detail,
                score=result["score"],
                severity=result["severity"],
                reason=reason,
            )
            if det_id and new_detection_cb:
                new_detection_cb({
                    "id": det_id, "monitor": "Registry Run Key", "name": name,
                    "detail": detail, "score": result["score"],
                    "severity": result["severity"], "reason": reason,
                })

    if is_first_run:
        print("[registry] Baseline saved.")
