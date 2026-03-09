import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "guardian.db")

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            monitor TEXT NOT NULL,
            name TEXT NOT NULL,
            detail TEXT,
            score INTEGER NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'active',
            reason TEXT
        );

        CREATE TABLE IF NOT EXISTS whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            label TEXT,
            added_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS baseline (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT,
            UNIQUE(monitor, key)
        );
    """)
    conn.commit()
    conn.close()

def add_detection(monitor, name, detail, score, severity, reason=""):
    conn = get_conn()
    c = conn.cursor()
    # Don't re-add if already active for same key
    c.execute(
        "SELECT id FROM detections WHERE monitor=? AND name=? AND status='active'",
        (monitor, name)
    )
    if c.fetchone():
        conn.close()
        return None
    c.execute(
        "INSERT INTO detections (timestamp, monitor, name, detail, score, severity, reason) VALUES (?,?,?,?,?,?,?)",
        (datetime.now().isoformat(), monitor, name, detail, score, severity, reason)
    )
    rowid = c.lastrowid
    conn.commit()
    conn.close()
    return rowid

def get_detections(status_filter=None):
    conn = get_conn()
    c = conn.cursor()
    if status_filter:
        c.execute("SELECT * FROM detections WHERE status=? ORDER BY timestamp DESC", (status_filter,))
    else:
        c.execute("SELECT * FROM detections ORDER BY timestamp DESC")
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

def update_detection_status(det_id, status):
    conn = get_conn()
    c = conn.cursor()
    c.execute("UPDATE detections SET status=? WHERE id=?", (status, det_id))
    conn.commit()
    conn.close()

def is_whitelisted(key):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT id FROM whitelist WHERE key=?", (key,))
    row = c.fetchone()
    conn.close()
    return row is not None

def add_to_whitelist(key, label=""):
    conn = get_conn()
    c = conn.cursor()
    try:
        c.execute(
            "INSERT OR IGNORE INTO whitelist (key, label, added_at) VALUES (?,?,?)",
            (key, label, datetime.now().isoformat())
        )
        conn.commit()
    except Exception:
        pass
    conn.close()

def get_whitelist():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM whitelist ORDER BY added_at DESC")
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

def remove_from_whitelist(key):
    conn = get_conn()
    c = conn.cursor()
    c.execute("DELETE FROM whitelist WHERE key=?", (key,))
    conn.commit()
    conn.close()

def get_baseline(monitor, key):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT value FROM baseline WHERE monitor=? AND key=?", (monitor, key))
    row = c.fetchone()
    conn.close()
    return row["value"] if row else None

def set_baseline(monitor, key, value):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "INSERT OR REPLACE INTO baseline (monitor, key, value) VALUES (?,?,?)",
        (monitor, key, value)
    )
    conn.commit()
    conn.close()

def get_all_baseline_keys(monitor):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT key FROM baseline WHERE monitor=?", (monitor,))
    rows = [r["key"] for r in c.fetchall()]
    conn.close()
    return rows

def get_stats():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT severity, COUNT(*) as cnt FROM detections WHERE status='active' GROUP BY severity")
    rows = {r["severity"]: r["cnt"] for r in c.fetchall()}
    conn.close()
    return rows
