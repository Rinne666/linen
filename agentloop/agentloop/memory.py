"""MM1/MM3: cross-run memory store (stdlib sqlite3 + optional FTS5).

Files live under ``<runs_root>/_memory/memory.sqlite3`` (0600). Memory rows are
append-only data with soft invalidation (``status='retired'``); every mutation is
written to ``memory_audit``. Memory text is ALWAYS ``NOT_EVIDENCE``: it can never
become a citation, verdict, runtime_verification fact or gate input.

Scopes:
- ``target``: only visible to runs whose source snapshot digest matches exactly.
- ``project``: visible to runs carrying the same project_id (non-empty).
- ``global``: visible to every run.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time

VALID_SCOPES = ("target", "project", "global")
VALID_KINDS = ("pattern", "false_positive", "lesson", "convention")
DEFAULT_TTL_DAYS = 0  # 0 = never expires

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    target_digest TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'active',
    ttl_days INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    last_used_at REAL,
    uses INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_mem_scope ON memories(scope, target_digest, project_id, status);
CREATE TABLE IF NOT EXISTS memory_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
"""


class MemoryError(ValueError):
    pass


class MemoryStore:
    def __init__(self, runs_root: str | Path):
        self.root = Path(runs_root) / "_memory"
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.db_path = self.root / "memory.sqlite3"
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._use_fts = True
        try:
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(id UNINDEXED, text)"
            )
        except sqlite3.OperationalError:
            self._use_fts = False
        self._conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    @staticmethod
    def _row(r: sqlite3.Row) -> dict:
        d = dict(r)
        try:
            d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
        except Exception:
            d["evidence"] = {}
        d["provenance"] = "NOT_EVIDENCE"
        d["verify_independently"] = True
        return d

    @staticmethod
    def _mid(scope: str, target_digest: str, project_id: str, kind: str, key: str, text: str) -> str:
        raw = f"{scope}|{target_digest}|{project_id}|{kind}|{key or text}".encode("utf-8")
        return "mem_" + hashlib.sha256(raw).hexdigest()[:16]

    def _audit(self, memory_id: str, action: str, actor: str, reason: str = "") -> None:
        self._conn.execute(
            "INSERT INTO memory_audit(memory_id, action, actor, reason, created_at) VALUES (?,?,?,?,?)",
            (memory_id, action, actor[:80], reason[:300], time.time()),
        )

    def add(
        self, *, scope: str, kind: str, text: str, target_digest: str = "", project_id: str = "",
        key: str = "", evidence: dict | None = None, confidence: float = 0.5,
        ttl_days: int = DEFAULT_TTL_DAYS, created_by: str = "",
    ) -> dict:
        if scope not in VALID_SCOPES:
            raise MemoryError(f"invalid scope {scope!r}")
        if kind not in VALID_KINDS:
            raise MemoryError(f"invalid kind {kind!r}")
        text = str(text or "").strip()[:4000]
        if not text:
            raise MemoryError("memory text must not be empty")
        if scope == "target" and not target_digest:
            raise MemoryError("target scope memory requires target_digest")
        mid = self._mid(scope, target_digest if scope == "target" else "", project_id if scope == "project" else "", kind, key, text)
        existing = self._conn.execute("SELECT * FROM memories WHERE id=?", (mid,)).fetchone()
        if existing is not None:
            out = self._row(existing)
            out["created"] = False
            return out
        now = time.time()
        with self._conn:
            self._conn.execute(
                "INSERT INTO memories(id, scope, target_digest, project_id, kind, key, text, evidence_json,"
                " confidence, status, ttl_days, created_by, created_at, uses)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
                (
                    mid, scope, target_digest if scope == "target" else "",
                    project_id if scope == "project" else "", kind, key[:160], text,
                    json.dumps(evidence or {}, ensure_ascii=False, sort_keys=True),
                    max(0.0, min(1.0, float(confidence))), "active", max(0, int(ttl_days or 0)),
                    created_by[:80], now,
                ),
            )
            if self._use_fts:
                self._conn.execute("INSERT INTO memories_fts(id, text) VALUES (?,?)", (mid, text))
            self._audit(mid, "add", created_by)
        row = self._conn.execute("SELECT * FROM memories WHERE id=?", (mid,)).fetchone()
        out = self._row(row)
        out["created"] = True
        return out

    def retire(self, memory_id: str, reason: str = "", actor: str = "") -> dict | None:
        """Soft invalidation only; rows are never physically deleted."""
        with self._conn:
            cur = self._conn.execute(
                "UPDATE memories SET status='retired' WHERE id=? AND status!='retired'", (memory_id,)
            )
            if cur.rowcount:
                self._audit(memory_id, "retire", actor, reason)
        row = self._conn.execute("SELECT * FROM memories WHERE id=?", (memory_id,)).fetchone()
        return self._row(row) if row is not None else None

    def list(self, *, scope: str | None = None, target_digest: str | None = None,
             kind: str | None = None, status: str | None = None, limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if scope:
            clauses.append("scope=?")
            params.append(scope)
        if target_digest is not None:
            clauses.append("target_digest=?")
            params.append(target_digest)
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM memories{where} ORDER BY created_at DESC, id LIMIT ?",
            (*params, max(1, min(1000, int(limit)))),
        ).fetchall()
        return [self._row(r) for r in rows]

    def query(self, q: str = "", *, target_digest: str = "", project_id: str = "",
              kinds: list[str] | None = None, limit: int = 5) -> list[dict]:
        """Recall active, in-scope memories. Target scope never crosses digest boundaries."""
        limit = max(1, min(20, int(limit or 5)))
        now = time.time()
        clauses = ["status='active'"]
        params: list = []
        scope_parts = ["scope='global'"]
        if target_digest:
            scope_parts.append("(scope='target' AND target_digest=?)")
            params.append(target_digest)
        if project_id:
            scope_parts.append("(scope='project' AND project_id=?)")
            params.append(project_id)
        clauses.append("(" + " OR ".join(scope_parts) + ")")
        clauses.append("(ttl_days=0 OR created_at + ttl_days * 86400 > ?)")
        params.append(now)
        if kinds:
            valid = [k for k in kinds if k in VALID_KINDS]
            if valid:
                clauses.append("kind IN (" + ",".join("?" for _ in valid) + ")")
                params.extend(valid)
        q = str(q or "").strip()
        rows: list[sqlite3.Row] = []
        if q and self._use_fts:
            tokens = re.findall(r"[\w\u4e00-\u9fff]+", q)[:12]
            if tokens:
                match = " AND ".join('"' + t.replace('"', "") + '"' for t in tokens)
                try:
                    fts_ids = [
                        r["id"] for r in self._conn.execute(
                            "SELECT id FROM memories_fts WHERE text MATCH ? LIMIT 200", (match,)
                        ).fetchall()
                    ]
                except sqlite3.OperationalError:
                    fts_ids = []
                if fts_ids:
                    ph = ",".join("?" for _ in fts_ids)
                    rows = self._conn.execute(
                        "SELECT * FROM memories WHERE id IN (" + ph + ") AND " + " AND ".join(clauses)
                        + " ORDER BY confidence DESC, uses DESC, created_at DESC LIMIT ?",
                        (*fts_ids, *params, limit),
                    ).fetchall()
        if not rows and q:
            clauses_like = clauses + ["LOWER(text) LIKE ?"]
            like = "%" + q.lower()[:200] + "%"
            rows = self._conn.execute(
                "SELECT * FROM memories WHERE " + " AND ".join(clauses_like)
                + " ORDER BY confidence DESC, uses DESC, created_at DESC LIMIT ?",
                (*params, like, limit),
            ).fetchall()
        elif not q:
            rows = self._conn.execute(
                "SELECT * FROM memories WHERE " + " AND ".join(clauses)
                + " ORDER BY confidence DESC, uses DESC, created_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = [self._row(r) for r in rows]
        if out:
            ids = [m["id"] for m in out]
            with self._conn:
                for mid in ids:
                    self._conn.execute(
                        "UPDATE memories SET uses=uses+1, last_used_at=? WHERE id=?", (now, mid)
                    )
                    self._audit(mid, "recall", "runtime")
        return out

    def audit_log(self, limit: int = 100) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM memory_audit ORDER BY id DESC LIMIT ?", (max(1, min(500, int(limit))),)
        ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict:
        out = {"total": 0, "by_status": {}, "by_scope": {}, "by_kind": {}}
        for r in self._conn.execute("SELECT COUNT(*) AS c FROM memories"):
            out["total"] = int(r["c"])
        for field, key in (("status", "by_status"), ("scope", "by_scope"), ("kind", "by_kind")):
            for r in self._conn.execute(f"SELECT {field} AS k, COUNT(*) AS c FROM memories GROUP BY {field}"):
                out[key][r["k"]] = int(r["c"])
        return out
