"""Event-sourced graph store for recursive subagent loops (stdlib SQLite).

Node kinds:
- agent: one subagent instance (the root agent has role='lead')
- fact:  immutable observation / candidate / verdict / coverage / fact summary

Edge types:
- spawned:    agent -> agent (parent loop spawned child subagent)
- produced:   agent -> fact  (subagent produced this fact)
- assesses:   fact(verdict) -> fact(candidate), data.decision carries the verdict
- references: fact -> agent (context passed at spawn) or fact -> fact (basis)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from .gates import evaluate_candidate
from .redact import redact_data

FACT_TYPES = {
    "observation", "candidate", "verdict", "coverage", "note", "source_snapshot",
    "coverage_unit", "summary", "runtime_verification", "plan", "open_question",
}
VERDICT_DECISIONS = {"supported", "rejected", "unresolved"}
SEMANTIC_LINK_RELATIONS = frozenset({"supports", "refutes", "derived_from", "traces_to", "covers", "arbitrates"})
DEFAULT_SUBGRAPH_EDGE_TYPES = frozenset({
    "derived_from", "supports", "refutes", "traces_to", "covers", "assesses", "references", "arbitrates",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    target_dir TEXT NOT NULL,
    snapshot_dir TEXT NOT NULL,
    source_digest TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    backend TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    stop_reason TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    finished_at REAL,
    config_json TEXT NOT NULL,
    report_json TEXT,
    harness_json TEXT
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TRIGGER IF NOT EXISTS events_no_update
BEFORE UPDATE ON events BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS events_no_delete
BEFORE DELETE ON events BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;
CREATE INDEX IF NOT EXISTS idx_events_run_seq ON events(run_id, seq);
CREATE TABLE IF NOT EXISTS nodes (
    run_id TEXT NOT NULL,
    id TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    seq INTEGER NOT NULL,
    updated_seq INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (run_id, id)
);
CREATE TABLE IF NOT EXISTS edges (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    id TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    type TEXT NOT NULL,
    seq INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS file_reads (
    run_id TEXT NOT NULL,
    file TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    PRIMARY KEY (run_id, file, agent_id, action)
);
"""


def _now() -> float:
    return time.time()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


class GraphStore:
    def __init__(self, db_path: str | Path, redact_secrets: list[str] | tuple[str, ...] | None = None):
        self.db_path = str(db_path)
        self._redact_secrets = tuple(s for s in (redact_secrets or ()) if isinstance(s, str) and len(s) >= 4)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(_SCHEMA)
            # Forward-only additive migration for ledgers created before harness fingerprints.
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(runs)").fetchall()}
            if "harness_json" not in cols:
                self._conn.execute("ALTER TABLE runs ADD COLUMN harness_json TEXT")

    def close(self) -> None:
        with self._lock:
            if getattr(self, "_closed", False):
                return
            self._closed = True
            self._conn.close()

    def _tx(self, fn):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                out = fn()
                self._conn.execute("COMMIT")
                return out
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _emit(self, run_id: str, type_: str, payload: dict) -> int:
        now = _now()
        safe_payload = redact_data(payload, self._redact_secrets)
        cur = self._conn.execute(
            "INSERT INTO events(run_id, type, payload, created_at) VALUES (?, ?, ?, ?)",
            (run_id, type_, json.dumps(safe_payload, ensure_ascii=False), now),
        )
        self._conn.execute("UPDATE runs SET updated_at=? WHERE run_id=?", (now, run_id))
        return int(cur.lastrowid)

    def _insert_node(self, run_id: str, node: dict, seq: int) -> None:
        d = dict(redact_data(dict(node), self._redact_secrets))
        label = d.pop("label")
        kind = d.pop("kind")
        self._conn.execute(
            "INSERT INTO nodes(run_id,id,kind,label,seq,updated_seq,data) VALUES (?,?,?,?,?,?,?)",
            (run_id, node["id"], kind, label, seq, seq, json.dumps(d, ensure_ascii=False)),
        )

    def _update_node(self, run_id: str, node: dict, seq: int) -> None:
        d = dict(redact_data(dict(node), self._redact_secrets))
        label = d.pop("label")
        kind = d.pop("kind")
        self._conn.execute(
            "UPDATE nodes SET label=?, updated_seq=?, data=? WHERE run_id=? AND id=?",
            (label, seq, json.dumps(d, ensure_ascii=False), run_id, node["id"]),
        )

    def _insert_edge(self, run_id: str, source: str, target: str, type_: str, data: dict, seq: int) -> None:
        edge_id = _edge_id(source, target, type_)
        self._conn.execute(
            "INSERT OR IGNORE INTO edges(run_id,id,source,target,type,seq,data) VALUES (?,?,?,?,?,?,?)",
            (run_id, edge_id, source, target, type_, seq, json.dumps(data, ensure_ascii=False)),
        )

    def _insert_edges_batch(self, run_id: str, specs: list, seq: int) -> None:
        for s, t, tp, d in specs:
            self._insert_edge(run_id, s, t, tp, d, seq)

    @staticmethod
    def _citation_line_sets(citations) -> dict[str, set[int]]:
        d: dict[str, set[int]] = {}
        for c in citations or []:
            if not isinstance(c, dict):
                continue
            f = str(c.get("file") or "").replace("\\", "/").lstrip("./")
            try:
                s = int(c.get("line_start"))
                e = int(c.get("line_end", s))
            except (TypeError, ValueError):
                continue
            if s < 1 or e < s:
                continue
            e = min(e, s + 39)  # same 40-line citation span cap as verify_citations
            d.setdefault(f, set()).update(range(s, e + 1))
        return d

    @classmethod
    def citation_coverage_ratio(cls, a, b) -> float:
        sa, sb = cls._citation_line_sets(a), cls._citation_line_sets(b)
        total_a = sum(len(v) for v in sa.values())
        total_b = sum(len(v) for v in sb.values())
        if not total_a or not total_b:
            return 0.0
        inter = sum(len(sa[f] & sb.get(f, set())) for f in sa)
        return inter / min(total_a, total_b)

    @staticmethod
    def _title_bigram_sim(a: str, b: str) -> float:
        def grams(x: str) -> set[str]:
            s = "".join(ch.lower() for ch in str(x or "") if ch.isalnum())
            return {s[i:i + 2] for i in range(max(0, len(s) - 1))}
        ga, gb = grams(a), grams(b)
        if not ga or not gb:
            return 0.0
        return len(ga & gb) / len(ga | gb)

    def _find_duplicate_candidate(self, run_id: str, citations, meta: dict, title: str = "") -> dict | None:
        """Fingerprint-based dedupe.

        Duplicate when citation-line coverage >= 0.75 AND (CWE compatible OR titles are
        clearly similar, i.e. character-bigram Jaccard >= 0.25). The title path allows merging
        the same flaw classified under two adjacent CWE labels (e.g. CWE-367 vs CWE-362)
        without merging genuinely different vulnerability classes at the same lines.
        """
        if not citations:
            return None
        cwe = str((meta or {}).get("cwe") or "").strip().upper()
        first_cite = citations[:1]
        for n in self.list_nodes(run_id, "fact"):
            if n.get("fact_type") != "candidate":
                continue
            nm = n.get("meta") or {}
            other_cits = n.get("citations") or []
            ncwe = str(nm.get("cwe") or "").strip().upper()
            coverage = self.citation_coverage_ratio(citations, other_cits)
            cwe_compatible = (not cwe) or (not ncwe) or cwe == ncwe
            title_sim = self._title_bigram_sim(title, n.get("title") or "")
            # Primary-locus rule: both candidates anchor on the same citation range (their
            # first citation) even when each also cites different supporting/contrast lines.
            primary_ratio = self.citation_coverage_ratio(first_cite, other_cits[:1]) if other_cits else 0.0
            if (
                coverage >= 0.85
                or (coverage >= 0.75 and (cwe_compatible or title_sim >= 0.25))
                or (coverage >= 0.65 and title_sim >= 0.25)
                or (primary_ratio >= 0.8 and (cwe_compatible or title_sim >= 0.25))
            ):
                return n
        return None

    # ------------------------------------------------------------------ runs

    def create_run(
        self, run_id: str, goal: str, target_dir: str, snapshot_dir: str, source_digest: str,
        manifest: dict, backend: str, model: str, config: dict, lead_agent_id: str,
        harness: dict | None = None,
    ) -> dict:
        now = _now()
        harness = dict(harness or {})

        def work():
            self._conn.execute(
                "INSERT INTO runs(run_id,goal,target_dir,snapshot_dir,source_digest,manifest_json,backend,model,status,created_at,updated_at,config_json,harness_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, goal, target_dir, snapshot_dir, source_digest,
                 json.dumps(manifest, ensure_ascii=False), backend, model, "running", now, now,
                 json.dumps(config, ensure_ascii=False), json.dumps(harness, ensure_ascii=False, sort_keys=True)),
            )
            self._emit(run_id, "run.created", {
                "run_id": run_id, "goal": goal, "backend": backend, "model": model,
                "source_digest": source_digest, "harness": harness,
            })
            node = {
                "id": lead_agent_id, "kind": "agent", "label": "Lead · 主控循环",
                "role": "lead", "mission": goal, "parent_id": None, "depth": 0,
                "state": "running", "steps_used": 0, "tool_calls": 0,
                "tokens": {"prompt": 0, "completion": 0, "total": 0, "cached": 0},
                "summary": "", "error": None, "files_read": [], "rejections": 0,
                "started_at": now, "finished_at": None,
            }
            seq = self._emit(run_id, "agent.spawned", {"node": node, "edges": []})
            self._insert_node(run_id, node, seq)

        self._tx(work)
        return self.get_run(run_id)

    def get_run(self, run_id: str) -> dict | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if r is None:
                return None
            d = dict(r)
            d["manifest"] = json.loads(d.pop("manifest_json"))
            d["config"] = json.loads(d.pop("config_json"))
            d["report"] = json.loads(d["report_json"]) if d["report_json"] else None
            del d["report_json"]
            raw_h = d.pop("harness_json", None)
            d["harness"] = json.loads(raw_h) if raw_h else {}
            return d

    def list_runs(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, goal, target_dir, backend, model, status, stop_reason, created_at, updated_at, finished_at FROM runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                counts = self._conn.execute(
                    "SELECT SUM(CASE WHEN kind='agent' THEN 1 ELSE 0 END) AS agents, "
                    "SUM(CASE WHEN kind='fact' THEN 1 ELSE 0 END) AS facts FROM nodes WHERE run_id=?",
                    (r["run_id"],),
                ).fetchone()
                d["agent_count"] = counts["agents"] or 0
                d["fact_count"] = counts["facts"] or 0
                out.append(d)
            return out

    def finish_run(self, run_id: str, status: str, stop_reason: str, report: dict) -> None:
        def work():
            now = _now()
            self._conn.execute(
                "UPDATE runs SET status=?, stop_reason=?, finished_at=?, updated_at=?, report_json=? WHERE run_id=?",
                (status, stop_reason, now, now, json.dumps(report, ensure_ascii=False), run_id),
            )
            self._emit(run_id, "run.finished", {"status": status, "stop_reason": stop_reason})
        self._tx(work)

    def mark_stopped(self, run_id: str, stop_reason: str = "stopped") -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE runs SET status='stopped', stop_reason=?, updated_at=? WHERE run_id=? AND status='running'",
                    (stop_reason, _now(), run_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ---------------------------------------------------------------- agents

    def spawn_agent(
        self, run_id: str, agent_id: str, parent_id: str | None, role: str, mission: str,
        depth: int, context_fact_ids: list[str] | None = None,
    ) -> dict:
        now = _now()

        def work():
            node = {
                "id": agent_id, "kind": "agent", "label": f"{role} · {agent_id[-4:]}",
                "role": role, "mission": mission, "parent_id": parent_id, "depth": depth,
                "state": "running", "steps_used": 0, "tool_calls": 0,
                "tokens": {"prompt": 0, "completion": 0, "total": 0, "cached": 0},
                "context_fact_ids": [str(x) for x in (context_fact_ids or [])],
                "summary": "", "error": None, "files_read": [], "rejections": 0,
                "started_at": now, "finished_at": None,
            }
            edges_spec = []
            if parent_id:
                edges_spec.append((parent_id, agent_id, "spawned", {"role": role}))
            for fid in context_fact_ids or []:
                if self.get_node(run_id, fid) is not None:
                    edges_spec.append((fid, agent_id, "references", {"kind": "spawn_context"}))
            seq = self._emit(run_id, "agent.spawned", {
                "node": node,
                "edges": [
                    {"id": _edge_id(s, t, tp), "source": s, "target": t, "type": tp, **d}
                    for s, t, tp, d in edges_spec
                ],
            })
            self._insert_node(run_id, node, seq)
            self._insert_edges_batch(run_id, edges_spec, seq)
            return node

        return self._tx(work)

    def _node_exists(self, run_id: str, node_id: str) -> bool:
        return self.get_node(run_id, node_id) is not None

    def _get_agent_data(self, run_id: str, agent_id: str) -> dict | None:
        r = self._conn.execute(
            "SELECT id, kind, label, data FROM nodes WHERE run_id=? AND id=?", (run_id, agent_id)
        ).fetchone()
        if r is None or r["kind"] != "agent":
            return None
        d = json.loads(r["data"])
        return {"id": r["id"], "kind": "agent", "label": r["label"], **d}

    def update_agent_progress(
        self, run_id: str, agent_id: str, usage: dict | None = None,
        step_delta: int = 0, tool_delta: int = 0, files_read: list[str] | None = None,
    ) -> dict | None:
        def work():
            d = self._get_agent_data(run_id, agent_id)
            if d is None:
                return None
            d["steps_used"] = int(d.get("steps_used", 0)) + step_delta
            d["tool_calls"] = int(d.get("tool_calls", 0)) + tool_delta
            if files_read:
                d["files_read"] = sorted(set(d.get("files_read") or []) | set(files_read))[:500]
            if usage:
                t = d.setdefault("tokens", {"prompt": 0, "completion": 0, "total": 0, "cached": 0})
                for k in ("prompt", "completion", "total", "cached"):
                    t[k] = int(t.get(k, 0)) + int(usage.get(k, 0) or 0)
            seq = self._emit(run_id, "agent.progress", {
                "agent_id": agent_id, "steps_used": d["steps_used"], "tokens": d["tokens"],
                "tool_calls": d["tool_calls"], "files_read_count": len(d.get("files_read") or []),
            })
            self._update_node(run_id, d, seq)
            return d
        return self._tx(work)

    def record_agent_telemetry(self, run_id: str, agent_id: str, **deltas) -> dict | None:
        """Accumulate compression/context telemetry counters on the agent node.

        Numeric values are summed; ``*_peak`` keys use max (per-agent peaks).
        """
        def work():
            d = self._get_agent_data(run_id, agent_id)
            if d is None:
                return None
            tel = d.setdefault("telemetry", {})
            for key, value in deltas.items():
                if value is None:
                    continue
                if key.endswith("_peak"):
                    tel[key] = max(int(tel.get(key, 0) or 0), int(value))
                else:
                    tel[key] = int(tel.get(key, 0) or 0) + int(value)
            seq = self._emit(run_id, "agent.telemetry", {"agent_id": agent_id, **{k: tel.get(k) for k in deltas}})
            self._update_node(run_id, d, seq)
            return d
        return self._tx(work)

    def record_injection_resisted(self, run_id: str, agent_id: str, role: str, tool: str, error: str, detail: str = "") -> None:
        """SEC6: observational event whenever a prompt-injection style escalation attempt is blocked."""
        def work():
            self._emit(run_id, "injection.resisted", {
                "agent_id": agent_id, "role": role, "tool": tool, "error": error, "detail": str(detail or "")[:200],
            })
        self._tx(work)

    def record_skill_usage(self, run_id: str, agent_id: str, skill: str, action: str = "read", ok: bool = True) -> None:
        """P1: append-only observation of an agent reading a skill (method guidance only)."""
        def work():
            self._emit(run_id, "skill.used", {
                "agent_id": agent_id, "skill": str(skill or "")[:160], "action": str(action or "read")[:24],
                "ok": bool(ok),
            })
        self._tx(work)

    def record_memory_recalled(self, run_id: str, agent_id: str, memory_ids: list[str], detail: str = "") -> None:
        def work():
            self._emit(run_id, "memory.recalled", {
                "agent_id": agent_id, "memory_ids": [str(x) for x in memory_ids[:20]], "detail": str(detail or "")[:200],
            })
        self._tx(work)

    def record_checkpoint(self, run_id: str, agent_id: str, step_no: int, artifact_sha: str, phase: str = "tool_exec") -> None:
        def work():
            self._emit(run_id, "agent.checkpoint", {
                "agent_id": agent_id, "step_no": int(step_no), "phase": phase,
                "artifact_sha": artifact_sha,
            })
        self._tx(work)

    def mark_interrupted_agents(self, run_id: str) -> list[str]:
        """LH2: on resume, mark agents left 'running' by a crash as interrupted."""
        interrupted: list[str] = []

        def work():
            for a in self.list_nodes(run_id, "agent"):
                if a.get("state") != "running":
                    continue
                d = dict(a)
                d["state"] = "interrupted"
                d["error"] = "process_interrupted"
                d["finished_at"] = _now()
                cur = self._conn.execute("SELECT seq FROM nodes WHERE run_id=? AND id=?", (run_id, a["id"])).fetchone()
                seq = int(cur["seq"]) if cur is not None else 0
                self._emit(run_id, "agent.interrupted", {"agent_id": a["id"], "role": a.get("role"), "state": "interrupted"})
                self._update_node(run_id, d, seq + 1)
                interrupted.append(a["id"])
        self._tx(work)
        return interrupted

    def record_phase(self, run_id: str, agent_id: str, phase: str, event: str, detail: str = "") -> None:
        """LP1: persist an explicit state-machine transition for replay/resume/tests."""
        def work():
            self._emit(run_id, "agent.phase", {
                "agent_id": agent_id, "phase": phase, "event": event, "detail": str(detail or "")[:300],
            })
        self._tx(work)

    def record_step(self, run_id: str, agent_id: str, step_no: int, kind: str, text: str = "", tool_calls: list | None = None, results: list | None = None) -> None:
        compact_tools = [
            {"name": tc.get("name"), "arguments": json.dumps(tc.get("arguments"), ensure_ascii=False, default=str) if not isinstance(tc.get("arguments"), str) else tc.get("arguments")}
            for tc in (tool_calls or [])[:12]
        ]
        compact_results = [
            {"name": res.get("name"), "preview": str(res.get("content", ""))[:900]}
            for res in (results or [])[:12]
        ]

        def work():
            self._emit(run_id, "agent.step", {
                "agent_id": agent_id, "step_no": step_no, "kind": kind,
                "text": (text or "")[:500], "tool_calls": compact_tools, "results": compact_results,
            })
        self._tx(work)

    def finish_agent(self, run_id: str, agent_id: str, state: str, summary: str = "", error: str | None = None, files_read: list[str] | None = None) -> dict | None:
        def work():
            d = self._get_agent_data(run_id, agent_id)
            if d is None:
                return None
            d["state"] = state
            d["summary"] = (summary or "")[:4000]
            d["error"] = error
            d["finished_at"] = _now()
            if files_read:
                d["files_read"] = sorted(set(d.get("files_read") or []) | set(files_read))[:500]
            seq = self._emit(run_id, "agent.finished", {"agent_id": agent_id, "state": state, "summary": d["summary"][:300]})
            self._update_node(run_id, d, seq)
            return d
        return self._tx(work)

    def record_file_access(self, run_id: str, agent_id: str, files: list[str], action: str) -> None:
        if not files:
            return

        def work():
            for f in files:
                self._conn.execute(
                    "INSERT OR IGNORE INTO file_reads(run_id,file,agent_id,action) VALUES (?,?,?,?)",
                    (run_id, f, agent_id, action),
                )
        self._tx(work)

    def coverage_files(self, run_id: str) -> tuple[set[str], set[str]]:
        """Return (read_files, grep_only_or_read_files) from actual tool access log."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT file, action FROM file_reads WHERE run_id=?", (run_id,)
            ).fetchall()
        read_files = {r["file"] for r in rows if r["action"] == "read"}
        touched = {r["file"] for r in rows}
        return read_files, touched

    def file_access_map(self, run_id: str) -> dict[str, dict[str, list[str]]]:
        """Return {file: {"read": [agent_id...], "grep": [agent_id...]}} from the tool access log."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT file, action, agent_id FROM file_reads WHERE run_id=? ORDER BY file, action, agent_id",
                (run_id,),
            ).fetchall()
        out: dict[str, dict[str, list[str]]] = {}
        for r in rows:
            action = "read" if r["action"] == "read" else "grep"
            bucket = out.setdefault(r["file"], {"read": [], "grep": []})
            if r["agent_id"] not in bucket[action]:
                bucket[action].append(r["agent_id"])
        return out

    def count_agents(self, run_id: str) -> int:
        with self._lock:
            r = self._conn.execute(
                "SELECT COUNT(*) AS c FROM nodes WHERE run_id=? AND kind='agent'", (run_id,)
            ).fetchone()
            return int(r["c"])

    def agent_context_ids(self, run_id: str, agent_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT source FROM edges WHERE run_id=? AND target=? AND type='references' ORDER BY seq",
                (run_id, agent_id),
            ).fetchall()
        return [r["source"] for r in rows if self.get_node(run_id, r["source"]) is not None]

    def agent_read_files(self, run_id: str, agent_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT file FROM file_reads WHERE run_id=? AND agent_id=? AND action='read' ORDER BY file",
                (run_id, agent_id),
            ).fetchall()
            return [r["file"] for r in rows]

    def files_read_map(self, run_id: str) -> dict[str, list[str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT file, agent_id FROM file_reads WHERE run_id=? ORDER BY file", (run_id,)
            ).fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            out.setdefault(r["file"], []).append(r["agent_id"])
        return out

    # ----------------------------------------------------------------- facts

    def add_fact(
        self, run_id: str, author_agent_id: str, fact_type: str, title: str, detail: str,
        citations: list[dict], meta: dict | None = None, context_fact_ids: list[str] | None = None,
        links: list[dict] | None = None,
    ) -> tuple[dict, bool]:
        if fact_type not in FACT_TYPES:
            raise ValueError(f"unsupported fact_type: {fact_type}")
        meta = dict(meta or {})
        clean_links: list[tuple[str, str]] = []
        seen_links: set[tuple[str, str]] = set()
        for item in (links or [])[:8]:
            if not isinstance(item, dict):
                raise ValueError("each link must be an object with target_fact_id and relation")
            target_id = str(item.get("target_fact_id") or "").strip()
            rel = str(item.get("relation") or "").strip()
            if rel not in SEMANTIC_LINK_RELATIONS:
                raise ValueError(f"unsupported link relation {rel!r}; allowed: {sorted(SEMANTIC_LINK_RELATIONS)}")
            if not target_id:
                raise ValueError("link target_fact_id must not be empty")
            pair = (target_id, rel)
            if pair not in seen_links:
                seen_links.add(pair)
                clean_links.append(pair)
        if fact_type == "verdict":
            target = meta.get("target_fact_id")
            decision = meta.get("decision")
            if decision not in VERDICT_DECISIONS:
                raise ValueError(f"verdict decision must be one of {sorted(VERDICT_DECISIONS)}")
            target_node = self.get_node(run_id, target) if target else None
            if not target_node or target_node["kind"] != "fact" or target_node.get("fact_type") != "candidate":
                raise ValueError(f"verdict target_fact_id must reference an existing candidate fact, got {target!r}")

        digest = hashlib.sha256(
            json.dumps(
                [
                    fact_type, title.strip(), citations, meta.get("target_fact_id"), meta.get("decision"),
                    meta.get("execution_id"), meta.get("arbitrates_fact_id"),
                    meta.get("status"), meta.get("question_id"), meta.get("owner"), meta.get("items"),
                ],
                sort_keys=True, ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()[:16]
        fact_id = f"f_{digest}"

        def work():
            existing = self.get_node(run_id, fact_id)
            if existing is not None:
                return existing, False
            if fact_type == "candidate":
                dup = self._find_duplicate_candidate(run_id, citations, meta, title)
                if dup is not None:
                    self._emit(run_id, "candidate.deduplicated", {
                        "agent_id": author_agent_id, "duplicate_of": dup["id"],
                        "title": title.strip()[:200], "cwe": meta.get("cwe"),
                    })
                    return dup, False
            for target_id, _rel in clean_links:
                tn = self.get_node(run_id, target_id)
                if not target_id or target_id == fact_id or not tn or tn.get("kind") != "fact":
                    raise ValueError(f"link target must be an existing fact other than self, got {target_id!r}")
            author = self._get_agent_data(run_id, author_agent_id) or {}
            node = {
                "id": fact_id, "kind": "fact", "label": title.strip()[:70],
                "fact_type": fact_type, "title": title.strip()[:300], "detail": detail,
                "citations": citations, "meta": meta,
                "author_agent_id": author_agent_id, "author_role": author.get("role", "unknown"),
                "created_at": _now(),
            }
            edges_spec: list[tuple[str, str, str, dict]] = [
                (author_agent_id, fact_id, "produced", {"fact_type": fact_type}),
            ]
            if fact_type == "verdict":
                dec = meta["decision"]
                edges_spec.append((fact_id, meta["target_fact_id"], "assesses", {"decision": dec}))
                if dec in ("supported", "rejected"):
                    sem = "supports" if dec == "supported" else "refutes"
                    edges_spec.append((fact_id, meta["target_fact_id"], sem, {"kind": "verdict_semantic", "gate": meta.get("gate")}))
            for target_id, rel in clean_links:
                edges_spec.append((fact_id, target_id, rel, {"kind": "semantic_link"}))
            for cid in (context_fact_ids or []):
                if cid != fact_id and cid != meta.get("target_fact_id") and self._node_exists(run_id, cid):
                    edges_spec.append((cid, fact_id, "references", {"kind": "fact_basis"}))
            seq = self._emit(run_id, "fact.added", {
                "node": node,
                "edges": [
                    {"id": _edge_id(s, t, tp), "source": s, "target": t, "type": tp, **d}
                    for s, t, tp, d in edges_spec
                ],
                "deduplicated": False,
            })
            self._insert_node(run_id, node, seq)
            self._insert_edges_batch(run_id, edges_spec, seq)
            return node, True

        return self._tx(work)

    def record_fact_rejection(self, run_id: str, agent_id: str, reason: str, detail: str) -> None:
        def work():
            d = self._get_agent_data(run_id, agent_id)
            seq = self._emit(run_id, "fact.rejected", {"agent_id": agent_id, "reason": reason, "detail": detail[:300]})
            if d is not None:
                d["rejections"] = int(d.get("rejections", 0)) + 1
                self._update_node(run_id, d, seq)
        self._tx(work)

    def get_node(self, run_id: str, node_id: str) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT id, kind, label, seq, updated_seq, data FROM nodes WHERE run_id=? AND id=?",
                (run_id, node_id),
            ).fetchone()
            return _row_to_node(r) if r is not None else None

    def list_nodes(self, run_id: str, kind: str | None = None) -> list[dict]:
        with self._lock:
            if kind:
                rows = self._conn.execute(
                    "SELECT id, kind, label, seq, updated_seq, data FROM nodes WHERE run_id=? AND kind=? ORDER BY seq, id",
                    (run_id, kind),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, kind, label, seq, updated_seq, data FROM nodes WHERE run_id=? ORDER BY seq, id",
                    (run_id,),
                ).fetchall()
            return [_row_to_node(r) for r in rows]

    def list_edges(self, run_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, source, target, type, seq, data FROM edges WHERE run_id=? ORDER BY rowid",
                (run_id,),
            ).fetchall()
            return [
                {"id": r["id"], "source": r["source"], "target": r["target"], "type": r["type"], "seq": r["seq"], **json.loads(r["data"])}
                for r in rows
            ]

    def subgraph(
        self, run_id: str, *, root_fact_ids: list[str] | None = None,
        fact_type: str | None = None, depth: int = 1,
        edge_types: list[str] | None = None, max_nodes: int = 40,
        require_record_review: bool = True,
    ) -> dict:
        """Bounded neighborhood subgraph over semantic fact-to-fact edges."""
        depth = max(1, min(3, int(depth or 1)))
        max_nodes = max(1, min(80, int(max_nodes or 40)))
        allowed_types = set(edge_types or DEFAULT_SUBGRAPH_EDGE_TYPES)
        facts = list(self.list_nodes(run_id, "fact"))
        fact_by_id = {n["id"]: n for n in facts}
        raw_edges = [
            e for e in self.list_edges(run_id)
            if e.get("type") in allowed_types and e.get("source") in fact_by_id and e.get("target") in fact_by_id
        ]
        adj: dict[str, list[tuple[str, dict]]] = {nid: [] for nid in fact_by_id}
        for e in raw_edges:
            adj[e["source"]].append((e["target"], e))
            adj[e["target"]].append((e["source"], e))

        seeds: list[str] = []
        missing: list[str] = []
        for fid in (root_fact_ids or [])[:20]:
            fid_s = str(fid)
            if fid_s in fact_by_id:
                if fid_s not in seeds:
                    seeds.append(fid_s)
            elif fid_s not in missing:
                missing.append(fid_s)
        if not seeds and fact_type:
            seeds = [n["id"] for n in facts if n.get("fact_type") == fact_type][-8:]

        selected: dict[str, int] = {}
        queue: list[tuple[str, int]] = []
        for sid in seeds:
            if sid not in selected and len(selected) < max_nodes:
                selected[sid] = 0
                queue.append((sid, 0))
        qi = 0
        while qi < len(queue):
            nid, d = queue[qi]
            qi += 1
            if d >= depth:
                continue
            for nb, _e in adj.get(nid, []):
                if nb in selected:
                    continue
                if len(selected) >= max_nodes:
                    continue
                selected[nb] = d + 1
                queue.append((nb, d + 1))

        truncated = any(nb not in selected for nid in selected for nb, _e in adj.get(nid, []))
        nodes_out = []
        for fid in sorted(selected.keys(), key=lambda x: (fact_by_id[x].get("seq", 0), x)):
            n = fact_by_id[fid]
            meta = n.get("meta") or {}
            item = {
                "fact_id": fid, "fact_type": n.get("fact_type"), "title": str(n.get("title") or "")[:100],
                "author_role": n.get("author_role"), "author_agent_id": n.get("author_agent_id"),
                "seq": n.get("seq", 0), "hop": selected[fid],
                "citation_refs": [f"{c.get('file')}:{c.get('line_start')}-{c.get('line_end')}" for c in (n.get("citations") or [])[:4]],
            }
            ft = n.get("fact_type")
            if ft == "candidate":
                item["status"] = evaluate_candidate(n, facts, require_record_review)
                item["severity"] = meta.get("severity")
                item["cwe"] = meta.get("cwe")
            elif ft == "verdict":
                item["decision"] = meta.get("decision")
                item["gate"] = meta.get("gate") or ("record_review" if n.get("author_role") == "record_verifier" else "candidate_review")
                item["target_fact_id"] = meta.get("target_fact_id")
            elif ft == "runtime_verification":
                item["runtime_validated"] = bool(meta.get("runtime_validated"))
                item["runtime_verdict"] = meta.get("verdict")
                item["target_fact_id"] = meta.get("target_fact_id")
            nodes_out.append(item)
        edges_out = [
            {
                "source": e["source"], "target": e["target"], "type": e["type"], "seq": e.get("seq", 0),
                **({"decision": e["decision"]} if "decision" in e else {}),
            }
            for e in sorted(raw_edges, key=lambda x: (x.get("seq", 0), x["id"]))
            if e["source"] in selected and e["target"] in selected
        ][:200]
        return {
            "ok": True, "seed_ids": seeds, "depth": depth, "edge_types": sorted(allowed_types),
            "node_count": len(nodes_out), "edge_count": len(edges_out),
            "truncated": truncated, "missing_fact_ids": missing[:10],
            "nodes": nodes_out, "edges": edges_out,
        }

    def effective_verdicts(self, run_id: str) -> dict[str, dict]:
        verdicts: dict[str, dict] = {}
        for f in self.list_nodes(run_id, "fact"):
            if f.get("fact_type") == "verdict":
                tid = (f.get("meta") or {}).get("target_fact_id")
                if tid:
                    verdicts[tid] = f
        return verdicts

    def rejection_count(self, run_id: str) -> int:
        with self._lock:
            r = self._conn.execute(
                "SELECT COUNT(*) AS c FROM events WHERE run_id=? AND type='fact.rejected'", (run_id,)
            ).fetchone()
            return int(r["c"])

    def events_since(self, run_id: str, since_seq: int = 0) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, type, payload, created_at FROM events WHERE run_id=? AND seq>? ORDER BY seq",
                (run_id, since_seq),
            ).fetchall()
            return [
                {"seq": r["seq"], "type": r["type"], "payload": json.loads(r["payload"]), "created_at": r["created_at"]}
                for r in rows
            ]

    def latest_seq(self) -> int:
        with self._lock:
            r = self._conn.execute("SELECT COALESCE(MAX(seq), 0) AS s FROM events").fetchone()
            return int(r["s"])

    def snapshot(self, run_id: str, since_seq: int = 0, max_events: int = 400) -> dict | None:
        run = self.get_run(run_id)
        if run is None:
            return None
        nodes = self.list_nodes(run_id)
        edges = self.list_edges(run_id)
        all_ev = self.events_since(run_id, since_seq)
        truncated_events = len(all_ev) > max_events
        ev = all_ev[-max_events:]
        latest_seq = self.latest_seq()
        counts = {
            "agents": sum(1 for n in nodes if n["kind"] == "agent"),
            "facts": sum(1 for n in nodes if n["kind"] == "fact"),
            "running": sum(1 for n in nodes if n["kind"] == "agent" and n.get("state") == "running"),
            "verdicts": sum(1 for n in nodes if n["kind"] == "fact" and n.get("fact_type") == "verdict"),
            "rejections": self.rejection_count(run_id),
        }
        return {
            "run": run, "nodes": nodes, "edges": edges, "events": ev,
            "latest_seq": latest_seq, "events_truncated": truncated_events, "counts": counts,
        }


def _edge_id(source: str, target: str, type_: str) -> str:
    return "e_" + hashlib.sha256(f"{source}|{target}|{type_}".encode()).hexdigest()[:14]


def _row_to_node(r: sqlite3.Row) -> dict:
    d = json.loads(r["data"])
    return {"id": r["id"], "kind": r["kind"], "label": r["label"], "seq": r["seq"], "updated_seq": r["updated_seq"], **d}


def _truncate_json(value, limit: int) -> str:
    s = json.dumps(value, ensure_ascii=False)
    return s if len(s) <= limit else s[: limit - 1] + "…"
