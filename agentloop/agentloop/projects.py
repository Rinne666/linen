"""Project registry linking audit runs to source-code projects.

Storage: a single small atomic JSON file (projects.json) inside runs_root.
- Every run maps to a project id (or explicit 'ungrouped'); legacy runs auto-group by target_dir.
- api_key is NEVER read into or persisted in project data (memory-only per-run credential).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import threading
import time
import uuid

from .runtime import RunConfig

ALLOWED_BACKENDS = ("openai", "anthropic")
RUN_MAP_UNGROUPED = "ungrouped"


def _title_for_target(target_dir: str) -> str:
    b = Path(target_dir).name or "project"
    return f"{b} · 安全审计"


class ProjectRegistry:
    def __init__(self, runs_root: str | Path, default_target: str, default_goal: str):
        self.runs_root = Path(runs_root)
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self.default_target = str(Path(default_target).resolve())
        self.default_goal = default_goal
        self.path = self.runs_root / "projects.json"
        self._lock = threading.RLock()
        self._data = {"version": 1, "projects": [], "run_map": {}}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.path.is_file():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    projs = raw.get("projects")
                    rmap = raw.get("run_map")
                    self._data = {
                        "version": 1,
                        "projects": [p for p in (projs or []) if isinstance(p, dict) and p.get("id")],
                        "run_map": {str(k): str(v) for k, v in (rmap or {}).items()},
                    }
            except Exception:
                # Keep empty in-memory registry on corrupt file; do not crash server.
                pass

    def _save_locked(self) -> None:
        tmp = self.path.with_suffix(f".json.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def _clean_settings(d) -> dict:
        if not isinstance(d, dict):
            return {}
        fields = RunConfig.__dataclass_fields__
        out = {}
        for k, v in d.items():
            if k in fields and isinstance(v, (int, float, bool)):
                out[k] = v
        return out

    def _clean_update_fields(self, payload: dict, for_create: bool, pid: str | None = None) -> dict:
        out = {}
        if "title" in payload or for_create:
            t = str(payload.get("title") or "").strip()[:120]
            if t:
                out["title"] = t
        if "goal" in payload:
            out["goal"] = str(payload.get("goal") or "").strip()[:2000]
        if "target_dir" in payload or for_create:
            td = str(payload.get("target_dir") or self.default_target).strip()
            p = Path(td)
            if not p.is_dir():
                raise ValueError(f"target_dir does not exist: {td}")
            out["target_dir"] = str(p.resolve())
        if "backend" in payload:
            b = str(payload.get("backend") or "openai").strip()
            if b not in ALLOWED_BACKENDS:
                raise ValueError("backend must be openai | anthropic")
            out["backend"] = b
        if "model" in payload:
            out["model"] = str(payload.get("model") or "").strip()[:120]
        if "base_url" in payload:
            out["base_url"] = str(payload.get("base_url") or "").strip()[:300]
        if "repo_url" in payload:
            out["repo_url"] = str(payload.get("repo_url") or "").strip()[:300]
        if "status" in payload and str(payload.get("status")) in ("active", "archived"):
            out["status"] = str(payload.get("status"))
        if "settings" in payload:
            merged = dict((self._get_locked(pid) or {}).get("settings") or {}) if pid and not for_create else {}
            merged.update(self._clean_settings(payload.get("settings")))
            out["settings"] = merged
        # Never copy api_key or other secret material into project storage.
        return out

    def _get_locked(self, pid: str | None) -> dict | None:
        if not pid:
            return None
        for p in self._data["projects"]:
            if p["id"] == pid:
                return p
        return None

    def get(self, pid: str) -> dict | None:
        with self._lock:
            p = self._get_locked(pid)
            return dict(p) if p else None

    def create_project(self, payload: dict) -> dict:
        with self._lock:
            fields = self._clean_update_fields(payload, for_create=True)
            now = time.time()
            proj = {
                "id": "proj_" + uuid.uuid4().hex[:10],
                "title": fields.get("title") or _title_for_target(fields["target_dir"]),
                "target_dir": fields["target_dir"],
                "goal": fields.get("goal") or self.default_goal,
                "backend": fields.get("backend", "openai"),
                "model": fields.get("model", ""),
                "base_url": fields.get("base_url", ""),
                "repo_url": fields.get("repo_url", ""),
                "settings": fields.get("settings", {}),
                "status": "active",
                "created_at": now,
                "updated_at": now,
            }
            self._data["projects"].append(proj)
            self._save_locked()
            return dict(proj)

    def update_project(self, pid: str, payload: dict) -> dict | None:
        with self._lock:
            p = self._get_locked(pid)
            if p is None:
                return None
            fields = self._clean_update_fields(payload, for_create=False, pid=pid)
            if "title" in fields:
                p["title"] = fields["title"]
            for k in ("goal", "target_dir", "backend", "model", "base_url", "repo_url", "status", "settings"):
                if k in fields:
                    p[k] = fields[k]
            p["updated_at"] = time.time()
            self._save_locked()
            return dict(p)

    def delete_project(self, pid: str) -> bool:
        """Remove grouping without deleting any run data. Runs become explicitly ungrouped."""
        with self._lock:
            before = len(self._data["projects"])
            self._data["projects"] = [p for p in self._data["projects"] if p["id"] != pid]
            if len(self._data["projects"]) == before:
                return False
            for rid, rp in list(self._data["run_map"].items()):
                if rp == pid:
                    self._data["run_map"][rid] = RUN_MAP_UNGROUPED
            self._save_locked()
            return True

    def project_id_for(self, run_id: str) -> str | None:
        with self._lock:
            pid = self._data["run_map"].get(run_id)
            return pid

    def assign_run(self, run_id: str, project_id: str) -> str:
        """Explicitly move a run to another existing project or to the ungrouped collection box."""
        with self._lock:
            pid = str(project_id or "").strip()
            if pid == RUN_MAP_UNGROUPED:
                self._data["run_map"][run_id] = RUN_MAP_UNGROUPED
                self._save_locked()
                return pid
            p = self._get_locked(pid)
            if p is None:
                raise ValueError(f"project not found: {pid}")
            self._data["run_map"][run_id] = pid
            self._save_locked()
            return pid

    def unassign_run(self, run_id: str) -> None:
        """Drop a deleted run's mapping without touching other projects/runs."""
        with self._lock:
            if run_id in self._data["run_map"]:
                del self._data["run_map"][run_id]
                self._save_locked()

    def _assign_locked(self, run_id: str, meta: dict, explicit_pid: str | None = None) -> str:
        if explicit_pid == RUN_MAP_UNGROUPED:
            self._data["run_map"][run_id] = RUN_MAP_UNGROUPED
            return RUN_MAP_UNGROUPED
        if explicit_pid:
            p = self._get_locked(explicit_pid)
            if p is None:
                raise ValueError(f"project not found: {explicit_pid}")
            self._data["run_map"][run_id] = explicit_pid
            return explicit_pid

        td = meta.get("target_dir") or self.default_target
        for p in self._data["projects"]:
            if p.get("status") != "archived" and p.get("target_dir") == td:
                self._data["run_map"][run_id] = p["id"]
                return p["id"]
        now = time.time()
        proj = {
            "id": "proj_" + uuid.uuid4().hex[:10],
            "title": _title_for_target(td),
            "target_dir": td,
            "goal": meta.get("goal") or self.default_goal,
            "backend": meta.get("backend") if meta.get("backend") in ALLOWED_BACKENDS else "openai",
            "model": meta.get("model") or "",
            "base_url": meta.get("base_url") or "",
            "settings": self._clean_settings(meta.get("settings") or {}),
            "status": "active",
            "created_at": now,
            "updated_at": now,
        }
        self._data["projects"].append(proj)
        self._data["run_map"][run_id] = proj["id"]
        return proj["id"]

    def assign_new_run(self, run_id: str, meta: dict, explicit_pid: str | None = None) -> str:
        with self._lock:
            pid = self._assign_locked(run_id, meta, explicit_pid=explicit_pid)
            self._save_locked()
            return pid

    def _sync_runs_locked(self, runs: list[dict]) -> bool:
        changed = False
        known = {p["id"] for p in self._data["projects"]}
        for r in runs:
            rid = r.get("run_id")
            if not rid:
                continue
            mapped = self._data["run_map"].get(rid)
            if mapped and mapped != RUN_MAP_UNGROUPED and mapped not in known:
                # Project record missing on disk; recreate group so run stays reachable.
                del self._data["run_map"][rid]
                mapped = None
            if not mapped:
                self._assign_locked(
                    rid,
                    {
                        "target_dir": r.get("target_dir") or self.default_target,
                        "goal": r.get("goal") or self.default_goal,
                        "backend": r.get("backend") or "openai",
                        "model": r.get("model") or "",
                    },
                    explicit_pid=RUN_MAP_UNGROUPED if mapped == RUN_MAP_UNGROUPED else None,
                )
                changed = True
        return changed

    def list_projects(self, runs: list[dict], stats_getter) -> list[dict]:
        with self._lock:
            if self._sync_runs_locked(runs):
                self._save_locked()
            run_map = dict(self._data["run_map"])
            projects = [dict(p) for p in self._data["projects"]]

        by_id = {}
        for r in runs:
            pid = run_map.get(r["run_id"])
            if pid:
                by_id.setdefault(pid, []).append(r)

        def pack(p: dict, rlist: list[dict], virtual: bool = False) -> dict:
            last = rlist[0] if rlist else None
            is_running = any(r.get("status") == "running" for r in rlist)
            last_status = "running" if is_running else (last["status"] if last else "idle")
            empty = {
                "confirmed": 0, "rejected": 0, "unverified": 0, "needs_validation": 0,
                "candidates": 0, "coverage_pct": 0.0, "agents": 0, "tokens": 0,
                "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                "runtime_validated": 0, "reviewed": 0, "human_confirmed": 0, "human_false_positive": 0,
            }
            latest_stats = dict(stats_getter(last["run_id"])) if last else dict(empty)
            # Aggregate across EVERY run in this group (same semantics as findings explorer),
            # never just the latest run. Keep stats_latest for callers that need last-run scope.
            agg = dict(empty)
            agg["severity_counts"] = dict(empty["severity_counts"])
            agg_cov_sum = 0.0
            agg_cov_n = 0
            for r in rlist:
                s = stats_getter(r["run_id"])
                for k in ("confirmed", "rejected", "unverified", "needs_validation", "candidates", "agents",
                          "tokens", "runtime_validated", "reviewed", "human_confirmed", "human_false_positive"):
                    agg[k] += int(s.get(k) or 0)
                for sv, cnt in (s.get("severity_counts") or {}).items():
                    if sv in agg["severity_counts"]:
                        agg["severity_counts"][sv] += int(cnt or 0)
                if isinstance(s.get("coverage_pct"), (int, float)) and r.get("status") != "running":
                    agg_cov_sum += float(s.get("coverage_pct") or 0)
                    agg_cov_n += 1
            agg["coverage_pct"] = round(agg_cov_sum / agg_cov_n, 2) if agg_cov_n else 0.0
            stats = agg
            act = max([float(p.get("updated_at") or 0)] + [float(r.get("created_at") or 0) for r in rlist])
            out = dict(p)
            out["virtual"] = virtual
            out["is_collection"] = virtual
            out["run_count"] = len(rlist)
            out["is_running"] = is_running
            out["last_run_id"] = last["run_id"] if last else None
            out["last_run_status"] = last_status
            out["last_run_created_at"] = last["created_at"] if last else None
            out["last_backend"] = (last.get("backend") if last else p.get("backend")) or "openai"
            out["last_model"] = (last.get("model") if last else p.get("model")) or ""
            out["activity"] = act
            out["stats"] = stats
            out["stats_scope"] = "all_runs"
            out["stats_latest"] = latest_stats
            out["stats_latest_run_id"] = last["run_id"] if last else None
            # Keep all runs for sorting/inline inspection (UI may still paginate).
            out["runs"] = [
                {
                    "run_id": r["run_id"], "status": r["status"], "backend": r.get("backend"),
                    "model": r.get("model"), "created_at": r.get("created_at"), "finished_at": r.get("finished_at"),
                    "agent_count": r.get("agent_count", 0), "fact_count": r.get("fact_count", 0),
                }
                for r in rlist
            ]
            return out

        out_list = []
        for p in projects:
            out_list.append(pack(p, by_id.get(p["id"], []), virtual=False))
        ung = by_id.get(RUN_MAP_UNGROUPED, [])
        if ung:
            out_list.append(pack({
                "id": RUN_MAP_UNGROUPED, "title": "未分组运行（收集箱）", "target_dir": "",
                "goal": "未归属具体项目的独立审计运行（删除项目分组后运行数据在此保留）。",
                "backend": "openai", "model": "", "base_url": "", "settings": {}, "status": "active",
                "created_at": ung[0].get("created_at") or time.time(), "updated_at": ung[0].get("created_at") or time.time(),
            }, ung, virtual=True))

        out_list.sort(key=lambda x: (x["status"] == "archived", not x["is_running"], -x["activity"]))
        return out_list
