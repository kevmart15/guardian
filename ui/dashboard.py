"""
Guardian Dashboard — redesigned for clarity and ease of use.
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox
import subprocess
import os
import sys
import threading
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import (
    get_detections, update_detection_status, add_to_whitelist,
    get_stats, get_whitelist, remove_from_whitelist,
)
from ui.icons import get_icon_path

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ── Design tokens ─────────────────────────────────────────────────────────────
BG         = "#0d1117"
SURFACE    = "#161b22"
SURFACE2   = "#21262d"
BORDER     = "#30363d"
ACCENT     = "#58a6ff"
TEXT       = "#e6edf3"
TEXT_MUTED = "#8b949e"

SEV_COLOR = {"HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#58a6ff", "INFO": "#8b949e"}
SEV_BG    = {"HIGH": "#2d1114", "MEDIUM": "#271d0c", "LOW": "#0c1a2e", "INFO": "#1c1c1c"}
SEV_BADGE = {"HIGH": "🔴 HIGH", "MEDIUM": "🟡 MED", "LOW": "🔵 LOW", "INFO": "⚪ INFO"}

MONITOR_ICON = {
    "Scheduled Task": "📅",
    "Registry Run Key": "🗝",
    "Process": "⚙️",
    "Filesystem": "📁",
    "Network": "🌐",
}


def _fmt_time(iso: str) -> str:
    try:
        dt = datetime.fromisoformat(iso)
        today = datetime.now().date()
        if dt.date() == today:
            return f"Today {dt.strftime('%H:%M')}"
        return dt.strftime("%b %d  %H:%M")
    except Exception:
        return iso[:16]


# ── Stat card ─────────────────────────────────────────────────────────────────

class StatCard(ctk.CTkFrame):
    def __init__(self, parent, label, value, color, **kw):
        super().__init__(parent, fg_color=SURFACE, corner_radius=10,
                         border_width=1, border_color=BORDER, **kw)
        self.columnconfigure(0, weight=1)

        ctk.CTkLabel(self, text=value, font=ctk.CTkFont(size=28, weight="bold"),
                     text_color=color).grid(row=0, column=0, pady=(12, 0))
        ctk.CTkLabel(self, text=label, font=ctk.CTkFont(size=11),
                     text_color=TEXT_MUTED).grid(row=1, column=0, pady=(0, 12))

    def update_value(self, value, color):
        for w in self.winfo_children():
            if isinstance(w, ctk.CTkLabel):
                info = w.cget("font")
                if "28" in str(info):
                    w.configure(text=value, text_color=color)
                    return


# ── Detection row ─────────────────────────────────────────────────────────────

class DetectionRow(ctk.CTkFrame):
    def __init__(self, parent, det: dict, on_select, **kw):
        sev = det["severity"]
        super().__init__(parent, fg_color=SURFACE2, corner_radius=8,
                         border_width=1, border_color=BORDER, cursor="hand2", **kw)
        self.det = det
        self._selected = False

        # Left severity bar
        bar = ctk.CTkFrame(self, fg_color=SEV_COLOR.get(sev, "#888"),
                           width=4, corner_radius=2)
        bar.pack(side="left", fill="y", padx=(0, 10), pady=6)

        # Icon + monitor
        icon = MONITOR_ICON.get(det["monitor"], "🔍")
        left = ctk.CTkFrame(self, fg_color="transparent", width=130)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        ctk.CTkLabel(left, text=f"{icon}  {det['monitor']}",
                     font=ctk.CTkFont(size=11), text_color=TEXT_MUTED,
                     anchor="w").pack(anchor="w", padx=4, pady=(8, 0))

        # Name
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.pack(side="left", fill="both", expand=True)
        name_text = det["name"] if len(det["name"]) <= 48 else det["name"][:45] + "…"
        ctk.CTkLabel(mid, text=name_text, font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=TEXT, anchor="w").pack(anchor="w", padx=4, pady=(8, 0))
        reason_short = det["reason"][:70] + "…" if len(det["reason"]) > 70 else det["reason"]
        ctk.CTkLabel(mid, text=reason_short, font=ctk.CTkFont(size=11),
                     text_color=TEXT_MUTED, anchor="w").pack(anchor="w", padx=4, pady=(0, 8))

        # Right side — badge + time
        right = ctk.CTkFrame(self, fg_color="transparent", width=120)
        right.pack(side="right", fill="y", padx=8)
        right.pack_propagate(False)
        badge_frame = ctk.CTkFrame(right, fg_color=SEV_BG.get(sev, SURFACE),
                                   corner_radius=6)
        badge_frame.pack(anchor="e", pady=(8, 2), padx=4)
        ctk.CTkLabel(badge_frame, text=SEV_BADGE.get(sev, sev),
                     text_color=SEV_COLOR.get(sev, "#888"),
                     font=ctk.CTkFont(size=11, weight="bold")).pack(padx=8, pady=2)

        ctk.CTkLabel(right, text=_fmt_time(det["timestamp"]),
                     font=ctk.CTkFont(size=10), text_color=TEXT_MUTED,
                     anchor="e").pack(anchor="e", padx=4)

        # Bind clicks
        self.bind("<Button-1>", lambda e: on_select(det))
        for child in self.winfo_children():
            child.bind("<Button-1>", lambda e: on_select(det))
            for gc in child.winfo_children():
                gc.bind("<Button-1>", lambda e: on_select(det))

    def set_selected(self, selected: bool):
        self._selected = selected
        self.configure(border_color=ACCENT if selected else BORDER,
                       fg_color="#1c2333" if selected else SURFACE2)


# ── Main dashboard ────────────────────────────────────────────────────────────

class DashboardWindow(ctk.CTk):
    def __init__(self, scan_callback=None):
        super().__init__()
        self.scan_callback = scan_callback
        self._filter = "ALL"
        self._selected_row: DetectionRow | None = None
        self._selected_det: dict | None = None
        self._scanning = False

        self.title("Guardian  —  Security Monitor")
        self.geometry("1000x680")
        self.minsize(800, 540)
        self.configure(fg_color=BG)
        try:
            self.iconbitmap(get_icon_path())
        except Exception:
            pass

        self._build()
        self.refresh()
        self.after(15000, self._auto_refresh)

    # ── Build UI ──────────────────────────────────────────────────────────────

    def _build(self):
        # ── Header ────────────────────────────────────────────────────────────
        header = ctk.CTkFrame(self, fg_color=SURFACE, corner_radius=0,
                              border_width=0)
        header.pack(fill="x")

        ctk.CTkLabel(header, text="🛡  Guardian",
                     font=ctk.CTkFont(size=22, weight="bold"),
                     text_color=ACCENT).pack(side="left", padx=20, pady=14)

        self.scan_btn = ctk.CTkButton(
            header, text="⟳  Scan Now", width=120, height=34,
            fg_color="#1f6feb", hover_color="#388bfd",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._scan_now
        )
        self.scan_btn.pack(side="right", padx=16, pady=12)

        ctk.CTkButton(
            header, text="📋  Whitelist", width=110, height=34,
            fg_color=SURFACE2, hover_color=BORDER, border_width=1,
            border_color=BORDER, text_color=TEXT,
            command=self._open_whitelist
        ).pack(side="right", padx=(0, 6), pady=12)

        self.last_scan_label = ctk.CTkLabel(
            header, text="", font=ctk.CTkFont(size=11), text_color=TEXT_MUTED
        )
        self.last_scan_label.pack(side="right", padx=16)

        # ── Stat cards ────────────────────────────────────────────────────────
        cards_row = ctk.CTkFrame(self, fg_color=BG)
        cards_row.pack(fill="x", padx=16, pady=(12, 0))

        self.card_high   = StatCard(cards_row, "High Threats",   "0", SEV_COLOR["HIGH"])
        self.card_medium = StatCard(cards_row, "Warnings",       "0", SEV_COLOR["MEDIUM"])
        self.card_low    = StatCard(cards_row, "Low / Info",     "0", SEV_COLOR["LOW"])
        self.card_safe   = StatCard(cards_row, "Marked Safe",    "0", "#3fb950")

        for i, card in enumerate([self.card_high, self.card_medium,
                                   self.card_low, self.card_safe]):
            card.grid(row=0, column=i, padx=6, pady=4, sticky="ew")
            cards_row.columnconfigure(i, weight=1)

        # ── Body (list + detail) ──────────────────────────────────────────────
        body = ctk.CTkFrame(self, fg_color=BG)
        body.pack(fill="both", expand=True, padx=16, pady=12)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        # Left — filter tabs + detection list
        left = ctk.CTkFrame(body, fg_color=SURFACE, corner_radius=10,
                            border_width=1, border_color=BORDER)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left.rowconfigure(1, weight=1)
        left.columnconfigure(0, weight=1)

        # Filter tab bar
        tab_bar = ctk.CTkFrame(left, fg_color=SURFACE2, corner_radius=0,
                               height=40)
        tab_bar.grid(row=0, column=0, sticky="ew")
        tab_bar.pack_propagate(False)

        self._tab_btns = {}
        tabs = [("ALL", "All"), ("active", "Active"), ("safe", "✅ Safe"), ("removed", "🗑 Removed")]
        for val, label in tabs:
            btn = ctk.CTkButton(
                tab_bar, text=label, width=80, height=32,
                fg_color=ACCENT if val == "ALL" else "transparent",
                text_color="white" if val == "ALL" else TEXT_MUTED,
                hover_color="#1f6feb", corner_radius=6,
                font=ctk.CTkFont(size=12),
                command=lambda v=val: self._set_filter(v)
            )
            btn.pack(side="left", padx=4, pady=4)
            self._tab_btns[val] = btn

        self.list_scroll = ctk.CTkScrollableFrame(left, fg_color="transparent")
        self.list_scroll.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        # Right — detail panel
        right = ctk.CTkFrame(body, fg_color=SURFACE, corner_radius=10,
                             border_width=1, border_color=BORDER)
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(3, weight=1)
        right.columnconfigure(0, weight=1)

        ctk.CTkLabel(right, text="Detection Details",
                     font=ctk.CTkFont(size=14, weight="bold"),
                     text_color=TEXT).grid(row=0, column=0, sticky="w", padx=16, pady=(14, 4))

        # Fields grid
        self.fields_frame = ctk.CTkFrame(right, fg_color=SURFACE2, corner_radius=8)
        self.fields_frame.grid(row=1, column=0, sticky="ew", padx=12, pady=4)
        self.fields_frame.columnconfigure(1, weight=1)

        self._field_vars = {}
        field_defs = [
            ("name",     "Name"),
            ("monitor",  "Monitor"),
            ("severity", "Severity"),
            ("score",    "Score"),
            ("time",     "Time"),
            ("status",   "Status"),
        ]
        for i, (key, label) in enumerate(field_defs):
            ctk.CTkLabel(self.fields_frame, text=label,
                         font=ctk.CTkFont(size=11), text_color=TEXT_MUTED,
                         anchor="e", width=70).grid(row=i, column=0, sticky="e", padx=(10, 6), pady=3)
            var = tk.StringVar(value="—")
            lbl = ctk.CTkLabel(self.fields_frame, textvariable=var,
                               font=ctk.CTkFont(size=12), text_color=TEXT,
                               anchor="w", wraplength=260)
            lbl.grid(row=i, column=1, sticky="w", padx=(0, 10), pady=3)
            self._field_vars[key] = var

        # Reason / detail text
        ctk.CTkLabel(right, text="Why it was flagged",
                     font=ctk.CTkFont(size=11, weight="bold"),
                     text_color=TEXT_MUTED).grid(row=2, column=0, sticky="w", padx=16, pady=(10, 2))

        self.reason_box = ctk.CTkTextbox(
            right, fg_color=SURFACE2, text_color=TEXT,
            font=ctk.CTkFont(size=12), corner_radius=8,
            border_width=1, border_color=BORDER,
            state="disabled"
        )
        self.reason_box.grid(row=3, column=0, sticky="nsew", padx=12, pady=4)

        # Action buttons
        actions = ctk.CTkFrame(right, fg_color="transparent")
        actions.grid(row=4, column=0, sticky="ew", padx=12, pady=(4, 14))
        actions.columnconfigure((0, 1, 2), weight=1)

        self.btn_safe = ctk.CTkButton(
            actions, text="✅  Mark Safe", height=36,
            fg_color="#1a4731", hover_color="#2ea043",
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled", command=self._mark_safe
        )
        self.btn_safe.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.btn_remove = ctk.CTkButton(
            actions, text="🗑  Dismiss", height=36,
            fg_color=SURFACE2, hover_color=BORDER,
            border_width=1, border_color=BORDER, text_color=TEXT,
            font=ctk.CTkFont(size=12),
            state="disabled", command=self._remove_threat
        )
        self.btn_remove.grid(row=0, column=1, padx=4, sticky="ew")

        self.btn_explorer = ctk.CTkButton(
            actions, text="📂  Location", height=36,
            fg_color=SURFACE2, hover_color=BORDER,
            border_width=1, border_color=BORDER, text_color=TEXT,
            font=ctk.CTkFont(size=12),
            state="disabled", command=self._open_location
        )
        self.btn_explorer.grid(row=0, column=2, padx=(4, 0), sticky="ew")

        # Empty state label (shown when no detection selected)
        self.empty_detail = ctk.CTkLabel(
            right, text="← Select a detection\nto see details",
            font=ctk.CTkFont(size=14), text_color=TEXT_MUTED,
            justify="center"
        )
        self.empty_detail.grid(row=3, column=0, sticky="nsew")

    # ── Refresh ───────────────────────────────────────────────────────────────

    def refresh(self):
        stats = get_stats()
        high   = stats.get("HIGH", 0)
        medium = stats.get("MEDIUM", 0)
        low    = stats.get("LOW", 0) + stats.get("INFO", 0)

        safe_dets = get_detections("safe")
        safe_count = len(safe_dets)

        self.card_high.update_value(str(high),   SEV_COLOR["HIGH"]   if high   else TEXT_MUTED)
        self.card_medium.update_value(str(medium), SEV_COLOR["MEDIUM"] if medium else TEXT_MUTED)
        self.card_low.update_value(str(low),     SEV_COLOR["LOW"]    if low    else TEXT_MUTED)
        self.card_safe.update_value(str(safe_count), "#3fb950")

        status_arg = None if self._filter == "ALL" else self._filter
        detections = get_detections(status_arg)
        self._render_list(detections)

        self.last_scan_label.configure(
            text=f"Last refresh: {datetime.now().strftime('%H:%M:%S')}"
        )

    def _render_list(self, detections):
        for w in self.list_scroll.winfo_children():
            w.destroy()
        self._selected_row = None

        if not detections:
            empty = ctk.CTkFrame(self.list_scroll, fg_color="transparent")
            empty.pack(expand=True, fill="both", pady=60)
            icon = "✅" if self._filter == "safe" else "🔍"
            msg  = "Nothing whitelisted yet." if self._filter == "safe" else \
                   "No detections — system looks clean." if self._filter in ("ALL", "active") else \
                   "No dismissed items."
            ctk.CTkLabel(empty, text=icon, font=ctk.CTkFont(size=40)).pack()
            ctk.CTkLabel(empty, text=msg,  font=ctk.CTkFont(size=14),
                         text_color=TEXT_MUTED).pack(pady=6)
            return

        for det in detections:
            row = DetectionRow(self.list_scroll, det, on_select=self._select)
            row.pack(fill="x", pady=3, padx=2)

    def _select(self, det: dict):
        # Deselect previous row
        if self._selected_row:
            self._selected_row.set_selected(False)

        # Find and highlight the new row
        for w in self.list_scroll.winfo_children():
            if isinstance(w, DetectionRow) and w.det["id"] == det["id"]:
                w.set_selected(True)
                self._selected_row = w
                break

        self._selected_det = det
        self.empty_detail.grid_remove()

        sev = det["severity"]
        self._field_vars["name"].set(det["name"])
        self._field_vars["monitor"].set(det["monitor"])
        self._field_vars["severity"].set(f"{SEV_BADGE.get(sev, sev)}")
        self._field_vars["score"].set(f"{det['score']} / 100")
        self._field_vars["time"].set(_fmt_time(det["timestamp"]))
        self._field_vars["status"].set(det["status"].capitalize())

        self.reason_box.configure(state="normal")
        self.reason_box.delete("1.0", "end")
        full = f"{det['reason']}\n\n{det['detail']}"
        self.reason_box.insert("1.0", full)
        self.reason_box.configure(state="disabled")

        self.btn_safe.configure(state="normal")
        self.btn_remove.configure(state="normal")
        self.btn_explorer.configure(state="normal")

    # ── Actions ───────────────────────────────────────────────────────────────

    def _set_filter(self, val):
        self._filter = val
        for k, btn in self._tab_btns.items():
            active = k == val
            btn.configure(
                fg_color=ACCENT if active else "transparent",
                text_color="white" if active else TEXT_MUTED,
            )
        self._clear_detail()
        self.refresh()

    def _scan_now(self):
        if self._scanning:
            return
        self._scanning = True
        self.scan_btn.configure(text="⟳  Scanning…", state="disabled")
        def _do():
            if self.scan_callback:
                self.scan_callback()
            self.after(0, self._scan_done)
        threading.Thread(target=_do, daemon=True).start()

    def _scan_done(self):
        self._scanning = False
        self.scan_btn.configure(text="⟳  Scan Now", state="normal")
        self.refresh()

    def _mark_safe(self):
        if not self._selected_det:
            return
        det = self._selected_det
        wl_key = f"{det['monitor'].lower().replace(' ', '')}:{det['name']}"
        add_to_whitelist(wl_key, det["name"])
        update_detection_status(det["id"], "safe")
        self._clear_detail()
        self.refresh()

    def _remove_threat(self):
        if not self._selected_det:
            return
        if not messagebox.askyesno(
            "Dismiss Detection",
            f"Dismiss this detection?\n\n\"{self._selected_det['name']}\"\n\n"
            "It will be moved to the Removed tab."
        ):
            return
        update_detection_status(self._selected_det["id"], "removed")
        self._clear_detail()
        self.refresh()

    def _open_location(self):
        if not self._selected_det:
            return
        detail = self._selected_det.get("detail", "")
        for part in detail.split("|"):
            part = part.strip()
            for prefix in ("Path:", "Execute:", "Value:"):
                if part.startswith(prefix):
                    path = part[len(prefix):].strip().strip('"')
                    folder = path if os.path.isdir(path) else os.path.dirname(path)
                    if os.path.isdir(folder):
                        subprocess.Popen(f'explorer "{folder}"', shell=True)
                        return
        messagebox.showinfo("Open Location", "No file path found for this detection.")

    def _open_whitelist(self):
        WhitelistWindow(self)

    def _clear_detail(self):
        self._selected_det = None
        self._selected_row = None
        for var in self._field_vars.values():
            var.set("—")
        self.reason_box.configure(state="normal")
        self.reason_box.delete("1.0", "end")
        self.reason_box.configure(state="disabled")
        self.btn_safe.configure(state="disabled")
        self.btn_remove.configure(state="disabled")
        self.btn_explorer.configure(state="disabled")
        self.empty_detail.grid()

    def _auto_refresh(self):
        self.refresh()
        self.after(15000, self._auto_refresh)

    def notify_new_detection(self, det):
        self.after(0, self.refresh)


# ── Whitelist window ──────────────────────────────────────────────────────────

class WhitelistWindow(ctk.CTkToplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Whitelist Manager")
        self.geometry("560x420")
        self.configure(fg_color=BG)
        self.grab_set()
        self._build()

    def _build(self):
        ctk.CTkLabel(self, text="✅  Whitelisted Items",
                     font=ctk.CTkFont(size=16, weight="bold"),
                     text_color=TEXT).pack(anchor="w", padx=20, pady=(16, 4))
        ctk.CTkLabel(self, text="These items will never trigger alerts.",
                     font=ctk.CTkFont(size=12), text_color=TEXT_MUTED).pack(anchor="w", padx=20)

        self.scroll = ctk.CTkScrollableFrame(self, fg_color=SURFACE, corner_radius=10)
        self.scroll.pack(fill="both", expand=True, padx=16, pady=12)

        self._render()

        ctk.CTkButton(self, text="Close", height=36, fg_color=SURFACE2,
                      border_width=1, border_color=BORDER, text_color=TEXT,
                      hover_color=BORDER, command=self.destroy).pack(pady=(0, 12))

    def _render(self):
        for w in self.scroll.winfo_children():
            w.destroy()
        items = get_whitelist()
        if not items:
            ctk.CTkLabel(self.scroll, text="Nothing whitelisted yet.",
                         text_color=TEXT_MUTED).pack(pady=24)
            return
        for item in items:
            row = ctk.CTkFrame(self.scroll, fg_color=SURFACE2, corner_radius=8,
                               border_width=1, border_color=BORDER)
            row.pack(fill="x", pady=3)
            ctk.CTkLabel(row, text=item["label"] or item["key"],
                         text_color=TEXT, anchor="w").pack(side="left", padx=12, pady=8)
            ctk.CTkLabel(row, text=item.get("added_at", "")[:10],
                         text_color=TEXT_MUTED, font=ctk.CTkFont(size=11)).pack(side="left")
            ctk.CTkButton(row, text="Remove", width=80, height=28,
                          fg_color="#2d1114", hover_color="#f85149",
                          text_color="#f85149", hover_text_color="white",
                          font=ctk.CTkFont(size=11),
                          command=lambda k=item["key"]: self._remove(k)).pack(side="right", padx=8, pady=6)

    def _remove(self, key):
        remove_from_whitelist(key)
        self._render()
