"""
Guardian — Entry point.
Runs monitors in background threads, shows system tray icon,
opens dashboard on click.
"""

import sys
import os
import threading
import time
import subprocess

# Add app root to path
sys.path.insert(0, os.path.dirname(__file__))

from db import init_db
from monitors import tasks, registry, processes, filesystem, network
from ui.dashboard import DashboardWindow
from ui.icons import get_tray_image, get_icon_path

try:
    from pystray import Icon, Menu, MenuItem
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False

# ── Globals ───────────────────────────────────────────────────────────────────

_dashboard: DashboardWindow | None = None
_tray_icon = None
_lock = threading.Lock()

MONITOR_INTERVALS = {
    "tasks":      5 * 60,   # every 5 min
    "registry":   5 * 60,
    "processes":  2 * 60,   # every 2 min
    "filesystem": 10 * 60,  # every 10 min
    "network":    5 * 60,
}


# ── Threat notification callback ──────────────────────────────────────────────

def _on_new_detection(det):
    global _dashboard
    if det["severity"] in ("HIGH", "MEDIUM"):
        _show_windows_toast(det)
    if _dashboard:
        try:
            _dashboard.notify_new_detection(det)
        except Exception:
            pass


def _show_windows_toast(det):
    sev = det["severity"]
    name = det["name"][:60]
    msg = f"[{sev}] {det['monitor']}: {name}"
    # Use PowerShell toast notification (works without extra deps)
    ps = (
        f"Add-Type -AssemblyName System.Windows.Forms;"
        f"$n = New-Object System.Windows.Forms.NotifyIcon;"
        f"$n.Icon = [System.Drawing.SystemIcons]::Warning;"
        f"$n.Visible = $true;"
        f"$n.ShowBalloonTip(6000, 'Guardian Alert', '{msg}', 'Warning');"
        f"Start-Sleep 7; $n.Dispose()"
    )
    subprocess.Popen(
        ["powershell", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


# ── Monitor loop ──────────────────────────────────────────────────────────────

def _monitor_loop(monitor_mod, interval, name):
    while True:
        try:
            monitor_mod.run_once(new_detection_cb=_on_new_detection)
        except Exception as e:
            print(f"[{name}] error: {e}")
        time.sleep(interval)


def _run_all_once():
    """Run all monitors immediately (used for Scan Now button)."""
    for mod in (tasks, registry, processes, filesystem, network):
        try:
            mod.run_once(new_detection_cb=_on_new_detection)
        except Exception as e:
            print(f"[scan] {mod.__name__}: {e}")


def _start_monitors():
    pairs = [
        (tasks,      "tasks"),
        (registry,   "registry"),
        (processes,  "processes"),
        (filesystem, "filesystem"),
        (network,    "network"),
    ]
    for mod, name in pairs:
        t = threading.Thread(
            target=_monitor_loop,
            args=(mod, MONITOR_INTERVALS[name], name),
            daemon=True
        )
        t.start()


# ── Dashboard ─────────────────────────────────────────────────────────────────

def _open_dashboard():
    global _dashboard
    if _dashboard and _dashboard.winfo_exists():
        _dashboard.lift()
        _dashboard.focus_force()
        return

    # Must run tkinter on main thread — schedule via after() if already running
    _dashboard = DashboardWindow(scan_callback=_run_all_once)
    _dashboard.mainloop()
    _dashboard = None


# ── Tray icon ─────────────────────────────────────────────────────────────────

def _make_tray_icon_image():
    return get_tray_image(64)


def _tray_open(icon, item):
    threading.Thread(target=_open_dashboard, daemon=True).start()


def _tray_scan(icon, item):
    threading.Thread(target=_run_all_once, daemon=True).start()


def _tray_exit(icon, item):
    icon.stop()
    os._exit(0)


def _start_tray():
    if not HAS_TRAY:
        return
    img = _make_tray_icon_image()
    menu = Menu(
        MenuItem("Open Dashboard", _tray_open, default=True),
        MenuItem("Scan Now",       _tray_scan),
        MenuItem("Exit Guardian",  _tray_exit),
    )
    icon = Icon("Guardian", img, "Guardian Security Monitor", menu)
    icon.run_detached()
    return icon


# ── Auto-start helper ─────────────────────────────────────────────────────────

def _register_autostart():
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    python_exe = sys.executable
    script = os.path.abspath(__file__)
    value = f'"{python_exe}" "{script}" --tray'
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "Guardian", 0, winreg.REG_SZ, value)
        winreg.CloseKey(key)
        print("[autostart] Registered in Run key.")
    except Exception as e:
        print(f"[autostart] Failed: {e}")


def _unregister_autostart():
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, "Guardian")
        winreg.CloseKey(key)
        print("[autostart] Removed from Run key.")
    except Exception as e:
        print(f"[autostart] {e}")


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()

    if "--register" in sys.argv:
        _register_autostart()
        print("Guardian set to launch on startup.")
        sys.exit(0)

    if "--unregister" in sys.argv:
        _unregister_autostart()
        sys.exit(0)

    print("[guardian] Starting monitors...")
    _start_monitors()

    tray_mode = "--tray" in sys.argv

    if tray_mode:
        print("[guardian] Running in tray mode. Right-click tray icon to open dashboard.")
        _start_tray()
        # Keep main thread alive
        try:
            while True:
                time.sleep(60)
        except KeyboardInterrupt:
            pass
    else:
        # Start tray in background and open dashboard immediately
        _start_tray()
        _open_dashboard()
