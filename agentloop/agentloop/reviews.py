"""Human review annotations for audit findings (separate from the agent evidence graph).

Stored per run in ``<run_dir>/.human_reviews.json`` (atomic write, mode 0600).
This deliberately never mutates the append-only event ledger, graph.sqlite3 or
the stored report: human judgments are advisory triage metadata only.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import time
from typing import Any

from .graph import GraphStore

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")
FACT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")

HUMAN_VERDICTS = {
    "confirmed_issue": "确认问题",
    "false_positive": "误报",
    "needs_review": "待复核",
    "needs_repro": "需复现",
}
MAX_NOTE_CHARS = 2000


class ReviewError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _validate_run_id(run_id: Any) -> str:
    rid = str(run_id or "")
    if not RUN_ID_RE.match(rid):
        raise ReviewError(400, "invalid run id")
    return rid


def _validate_fact_id(fact_id: Any) -> str:
    fid = str(fact_id or "")
    if not FACT_ID_RE.match(fid):
        raise ReviewError(400, "invalid fact id")
    return fid


class HumanReviewStore:
    def __init__(self, runs_root: str | Path):
        self.runs_root = Path(runs_root)

    def path(self, run_id: str) -> Path:
        rid = _validate_run_id(run_id)
        return self.runs_root / rid / ".human_reviews.json"

    def _load(self, run_id: str) -> dict:
        p = self.path(run_id)
        if not p.is_file():
            return {"version": 1, "run_id": run_id, "reviews": {}}
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("reviews"), dict):
                return {"version": 1, "run_id": run_id, "reviews": dict(raw["reviews"])}
        except Exception:
            pass
        return {"version": 1, "run_id": run_id, "reviews": {}}

    def _write(self, run_id: str, data: dict) -> None:
        p = self.path(run_id)
        tmp = p.with_name(p.name + f".tmp.{os.getpid()}")
        body = json.dumps(data, ensure_ascii=False, indent=2)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, p)

    def ensure_run_exists(self, run_id: str) -> None:
        rid = _validate_run_id(run_id)
        if not (self.runs_root / rid / "graph.sqlite3").is_file():
            raise ReviewError(404, f"run not found: {rid}")

    def list(self, run_id: str) -> dict:
        rid = _validate_run_id(run_id)
        self.ensure_run_exists(rid)
        data = self._load(rid)
        reviews = data.get("reviews") or {}
        counts = {k: 0 for k in HUMAN_VERDICTS}
        for r in reviews.values():
            v = r.get("verdict") if isinstance(r, dict) else None
            if v in counts:
                counts[v] += 1
        return {"run_id": rid, "reviews": reviews, "counts": counts, "total": len(reviews)}

    def put(self, run_id: str, fact_id: str, verdict: Any, note: Any = "") -> dict:
        rid = _validate_run_id(run_id)
        fid = _validate_fact_id(fact_id)
        self.ensure_run_exists(rid)
        v = str(verdict or "").strip()
        if v not in HUMAN_VERDICTS:
            raise ReviewError(400, f"verdict must be one of {sorted(HUMAN_VERDICTS)}")
        text = str(note or "")
        if len(text) > MAX_NOTE_CHARS:
            raise ReviewError(400, f"note too long (max {MAX_NOTE_CHARS} chars)")
        store = GraphStore(self.runs_root / rid / "graph.sqlite3")
        try:
            node = store.get_node(rid, fid)
        finally:
            store.close()
        if node is None:
            raise ReviewError(404, f"fact not found in run {rid}: {fid}")
        data = self._load(rid)
        entry = {
            "fact_id": fid, "verdict": v, "verdict_label": HUMAN_VERDICTS[v],
            "note": text, "updated_at": time.time(), "actor": "console",
        }
        data["reviews"][fid] = entry
        self._write(rid, data)
        return entry

    def delete(self, run_id: str, fact_id: str) -> dict:
        rid = _validate_run_id(run_id)
        fid = _validate_fact_id(fact_id)
        self.ensure_run_exists(rid)
        data = self._load(rid)
        existed = fid in data["reviews"]
        if existed:
            del data["reviews"][fid]
            self._write(rid, data)
        return {"ok": True, "run_id": rid, "fact_id": fid, "removed": existed}
