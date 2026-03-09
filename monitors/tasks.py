"""
Scheduled Task Monitor
Baselines all tasks on first run, then diffs every 5 min.
Specifically catches SoftLanding-style COM handler tasks.
"""

import subprocess
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import add_detection, is_whitelisted, get_all_baseline_keys, set_baseline, get_baseline
from classifier import classify


def _get_tasks():
    """Returns list of dicts with task info via PowerShell."""
    ps = (
        "Get-ScheduledTask | ForEach-Object {"
        "  $a = $_.Actions | Select-Object -First 1;"
        "  [PSCustomObject]@{"
        "    Name=$_.TaskName; Path=$_.TaskPath; State=$_.State;"
        "    Author=$_.Author;"
        "    ActionType=$a.CimClass.CimClassName;"
        "    Execute=if($a.Execute){$a.Execute}else{''};"
        "    ClassId=if($a.ClassId){$a.ClassId}else{''}"
        "  }"
        "} | ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.check_output(
            ["powershell", "-NonInteractive", "-Command", ps],
            stderr=subprocess.DEVNULL, timeout=30
        )
        data = json.loads(result.decode("utf-8", errors="replace"))
        if isinstance(data, dict):
            data = [data]
        return data
    except Exception:
        return []


def _task_key(task):
    return f"{task.get('Path','')}{task.get('Name','')}"


def run_once(new_detection_cb=None):
    tasks = _get_tasks()
    baseline_keys = set(get_all_baseline_keys("tasks"))
    is_first_run = len(baseline_keys) == 0

    for task in tasks:
        key = _task_key(task)
        name = task.get("Name", "")
        path = task.get("Path", "")
        author = task.get("Author") or ""
        action_type = task.get("ActionType", "")
        execute = task.get("Execute", "")
        class_id = task.get("ClassId", "")

        is_com = "ComHandler" in action_type
        detail_parts = [f"Path: {path}"]
        if is_com:
            detail_parts.append(f"COM Handler (ClassId: {class_id})")
            detail_parts.append("No author" if not author.strip() else f"Author: {author}")
        else:
            detail_parts.append(f"Execute: {execute}")
        if author.strip():
            detail_parts.append(f"Author: {author}")
        else:
            detail_parts.append("No author")

        detail = " | ".join(detail_parts)

        if is_first_run:
            set_baseline("tasks", key, detail)
            continue

        if key in baseline_keys:
            continue

        # New task — not in baseline
        if is_whitelisted(f"tasks:{key}"):
            continue

        result = classify(name, detail, execute, monitor="tasks")
        if result["score"] < 10 and not is_com:
            set_baseline("tasks", key, detail)
            continue

        reason = "; ".join(result["reasons"]) if result["reasons"] else "New scheduled task"
        det_id = add_detection(
            monitor="Scheduled Task",
            name=name,
            detail=detail,
            score=result["score"],
            severity=result["severity"],
            reason=reason,
        )
        if det_id and new_detection_cb:
            new_detection_cb({
                "id": det_id, "monitor": "Scheduled Task", "name": name,
                "detail": detail, "score": result["score"],
                "severity": result["severity"], "reason": reason,
            })

    if is_first_run:
        print("[tasks] Baseline saved.")
