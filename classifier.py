"""
Smart threat classifier.
Returns a score 0-100 and a severity label.
Knows the difference between pirated games/cheats and real malware.
"""

import os
import re

# ── Pirate / cheat indicators ─────────────────────────────────────────────────
PIRATE_KEYWORDS = [
    "goldberg", "skidrow", "codex", "reloaded", "tenoke", "fitgirl",
    "dodi", "empress", "gog", "plaza", "hoodlum", "razor1911",
    "crack", "keygen", "trainer", "nosteam", "steam_emu",
    # DMA / cheat tools (not token stealers)
    "leechcore", "vmm.dll", "pcileech", "fpga", "dma",
    # Common cheat folder patterns
    "cheat engine", "cheatengine", "wemod",
]

PIRATE_NAME_PATTERNS = [
    r"^BBC-",           # BBC cheat provider
    r"ESP",             # Wall-hack / ESP cheats
    r"aimbot",
    r"wallhack",
    r"triggerbot",
]

# Drives / paths where pirated games typically live (not system paths)
GAME_DRIVE_ROOTS = ["D:\\", "E:\\", "F:\\", "G:\\"]

# ── Real threat indicators ────────────────────────────────────────────────────
THREAT_PATHS = [
    os.environ.get("TEMP", ""),
    os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
    os.path.expandvars(r"%APPDATA%\LocalLow"),
]

THREAT_KEYWORDS = [
    "softlanding", "igdump", "valonity",
    "stealer", "grabber", "clipper", "keylog",
    "discord", "webhook", "token", "steal",
    "cryptostealer", "walletstealer",
]

# Process names that should ONLY run from System32
SYSTEM_PROCESS_NAMES = {
    "svchost.exe": r"C:\Windows\System32\svchost.exe",
    "sihost.exe":  r"C:\Windows\System32\sihost.exe",
    "lsass.exe":   r"C:\Windows\System32\lsass.exe",
    "csrss.exe":   r"C:\Windows\System32\csrss.exe",
    "wininit.exe": r"C:\Windows\System32\wininit.exe",
}

# Hidden / dot-prefixed folder names in AppData (Vidar signature)
DOT_FOLDER_PATTERN = re.compile(r"[Aa]pp[Dd]ata\\[^\\]+\\\.[a-z]")

# Random hex-ish folder names (malware drop folders)
HEX_FOLDER_PATTERN = re.compile(r"[A-Fa-f0-9]{8,}")


def classify(name: str, detail: str = "", path: str = "", monitor: str = "") -> dict:
    """
    Returns:
        score      : int 0-100
        severity   : 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
        is_pirate  : bool
        reasons    : list[str]
    """
    score = 0
    reasons = []
    is_pirate = False
    name_lower = name.lower()
    detail_lower = detail.lower()
    path_lower = path.lower()

    # ── Pirate / cheat checks ────────────────────────────────────────────────
    for kw in PIRATE_KEYWORDS:
        if kw in name_lower or kw in detail_lower or kw in path_lower:
            is_pirate = True
            reasons.append(f"Pirate/cheat keyword: {kw}")
            break

    for pat in PIRATE_NAME_PATTERNS:
        if re.search(pat, name, re.IGNORECASE):
            is_pirate = True
            reasons.append(f"Cheat name pattern: {pat}")
            break

    if path:
        for root in GAME_DRIVE_ROOTS:
            if path.upper().startswith(root):
                is_pirate = True
                reasons.append(f"File on game drive ({root})")
                break

    # If pirate, cap score low and return early
    if is_pirate:
        return {
            "score": 15,
            "severity": "INFO",
            "is_pirate": True,
            "reasons": reasons,
        }

    # ── Real threat checks ───────────────────────────────────────────────────

    # COM handler scheduled task with no author = SoftLanding signature
    if monitor == "tasks" and "com handler" in detail_lower and "no author" in detail_lower:
        score += 50
        reasons.append("COM handler scheduled task with no author (SoftLanding pattern)")

    # Scheduled task in user-named path (not \Microsoft\*)
    if monitor == "tasks" and "\\Microsoft\\" not in detail and "S-1-5-" in detail:
        score += 20
        reasons.append("Scheduled task under user SID path")

    # Running from Temp or suspicious AppData
    for tp in THREAT_PATHS:
        if tp and path_lower.startswith(tp.lower()):
            score += 35
            reasons.append(f"Executable in suspicious path: {tp}")
            break

    # AppData\LocalLow (Vidar / IGDump pattern)
    if "appdata\\locallow" in path_lower or "locallow" in detail_lower:
        score += 30
        reasons.append("Located in AppData\\LocalLow (common dropper/stealer path)")

    # Hidden dot-folder in AppData
    if DOT_FOLDER_PATTERN.search(path) or DOT_FOLDER_PATTERN.search(detail):
        score += 25
        reasons.append("Hidden dot-folder in AppData (stealer signature)")

    # Random hex folder name
    folder = os.path.basename(os.path.dirname(path)) if path else ""
    if HEX_FOLDER_PATTERN.fullmatch(folder):
        score += 20
        reasons.append(f"Random hex folder name: {folder}")

    # Known threat keywords in name/detail
    for kw in THREAT_KEYWORDS:
        if kw in name_lower or kw in detail_lower:
            score += 25
            reasons.append(f"Threat keyword: {kw}")
            break

    # Spoofed system process name running from wrong path
    for proc_name, expected_path in SYSTEM_PROCESS_NAMES.items():
        if name_lower == proc_name and path and not path.lower().startswith(
            expected_path.lower().rstrip(proc_name)
        ):
            score += 45
            reasons.append(f"System process name running from wrong path: {path}")
            break

    # HTTP (port 80) outbound from non-browser
    if monitor == "network" and ":80" in detail and "non-browser" in detail_lower:
        score += 30
        reasons.append("Outbound HTTP (plaintext) from non-browser process")

    # New registry Run key pointing to suspicious path
    if monitor == "registry":
        for tp in THREAT_PATHS:
            if tp and tp.lower() in detail_lower:
                score += 40
                reasons.append(f"New Run key pointing to suspicious path")
                break

    score = min(score, 100)

    if score >= 60:
        severity = "HIGH"
    elif score >= 30:
        severity = "MEDIUM"
    elif score >= 10:
        severity = "LOW"
    else:
        severity = "INFO"

    return {
        "score": score,
        "severity": severity,
        "is_pirate": False,
        "reasons": reasons,
    }
