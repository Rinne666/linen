"""SEC7/ops: run retention pruning and safe backup listing (dry-run by default).

Pruning never deletes: eligible run directories are moved under
``<runs_root>/_trash/prune-<ts>/``. Protected directories (``_auth``, ``_memory``,
``_repos``, ``_settings``, ``_trash``) are never touched. Backup listings skip
credential material (``_auth/``, ``auth.sqlite3``, ``jwt.key``).
"""
from __future__ import annotations

import shutil
import time
from pathlib import Path

PROTECTED_DIRS = frozenset({"_auth", "_memory", "_repos", "_settings", "_trash"})
SENSITIVE_NAMES = frozenset({"auth.sqlite3", "jwt.key", "setup-token.txt"})


def _run_mtime(run_dir: Path) -> float:
    stamps = []
    for name in ("report.json", "graph.sqlite3"):
        p = run_dir / name
        if p.exists():
            try:
                stamps.append(p.stat().st_mtime)
            except OSError:
                pass
    if stamps:
        return max(stamps)
    try:
        return run_dir.stat().st_mtime
    except OSError:
        return 0.0


def classify_runs(runs_root: str | Path, older_than_days: float = 30.0, now: float | None = None) -> dict:
    root = Path(runs_root)
    now_ts = time.time() if now is None else float(now)
    cutoff = now_ts - max(0.0, float(older_than_days)) * 86400.0
    prunable, kept, protected = [], [], []
    if root.is_dir():
        for entry in sorted(root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            if entry.name in PROTECTED_DIRS:
                protected.append(entry.name)
                continue
            if not ((entry / "graph.sqlite3").is_file() or (entry / "report.json").is_file()):
                kept.append({"name": entry.name, "reason": "not_a_run_dir"})
                continue
            mtime = _run_mtime(entry)
            info = {"name": entry.name, "mtime": round(mtime, 3)}
            if mtime < cutoff:
                prunable.append(info)
            else:
                kept.append(info)
    return {
        "runs_root": str(root),
        "older_than_days": float(older_than_days),
        "cutoff": cutoff,
        "prunable": prunable,
        "kept": kept,
        "protected_excluded": protected,
        "dry_run": True,
    }


def prune_runs(runs_root: str | Path, older_than_days: float = 30.0, apply: bool = False, now: float | None = None) -> dict:
    report = classify_runs(runs_root, older_than_days, now=now)
    report["dry_run"] = not apply
    if apply and report["prunable"]:
        root = Path(runs_root)
        ts = int(time.time() if now is None else now)
        trash = root / "_trash" / f"prune-{ts}"
        trash.mkdir(parents=True, exist_ok=True)
        moved = []
        for item in report["prunable"]:
            src = root / item["name"]
            dst = trash / item["name"]
            shutil.move(str(src), str(dst))
            moved.append(item["name"])
        report["moved_to"] = str(trash)
        report["moved"] = moved
    return report


def backup_entries(runs_root: str | Path) -> list[str]:
    """Return relative entry names safe to archive (excludes credential material)."""
    root = Path(runs_root)
    out: list[str] = []
    if not root.is_dir():
        return out
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.name in ("_auth", "_trash") or entry.name in SENSITIVE_NAMES:
            continue
        out.append(entry.name)
    return out
