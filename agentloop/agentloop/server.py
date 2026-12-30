"""Zero-dependency HTTP server + live graph API for agentloop (stdlib only)."""

from __future__ import annotations

from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .auth import AuthError, AuthManager, COOKIE_NAME
from .backends import DEFAULT_LOCAL_GATEWAY_API_KEY, DEFAULT_OPENAI_BASE_URL, DEFAULT_OPENAI_MODEL
from .capabilities import (
    CapabilityError, CapabilityStore, SkillStore, build_tool_catalog, catalog_roles,
    effective_tool_entry, validate_tool_override,
)
from .fs_picker import FsPickerError, list_directories, pick_directory_native
from .git_source import GitSourceError, clone_github_repo
from .graph import GraphStore
from .memory import MemoryStore
from .process_view import build_process_payload, build_replay_payload
from .projects import ProjectRegistry, RUN_MAP_UNGROUPED
from .runtime import AgentLoopRunner, CODE_EXTS, evaluate_candidate

DEFAULT_GOAL = "对示例商城源码执行一次多子代理安全审计：侦察、分线猎查、独立复核、覆盖复盘与缺口补查，输出证据可核验的结论。"


class RunManager:
    def __init__(self, runs_root: str | Path, default_target: str | Path,
                 skills_root: str | Path | None = None, plugins_root: str | Path | None = None,
                 mcp_config: str | Path | None = None, backend_factory=None):
        self.runs_root = Path(runs_root)
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self.repos_root = self.runs_root / "_repos"
        self.default_target = str(Path(default_target).resolve())
        self.skills_root = Path(skills_root) if skills_root is not None else None
        self.plugins_root = Path(plugins_root) if plugins_root is not None else None
        self.mcp_config = Path(mcp_config) if mcp_config is not None else None
        self.backend_factory = backend_factory
        self._lock = threading.Lock()
        self._runners: dict[str, AgentLoopRunner] = {}
        self._threads: dict[str, threading.Thread] = {}
        self.registry = ProjectRegistry(self.runs_root, self.default_target, DEFAULT_GOAL)
        self._stats_cache: dict[str, tuple[float, dict]] = {}
        self._stats_lock = threading.Lock()

    def start_run(self, payload: dict) -> str:
        explicit_pid = str(payload.get("project_id") or "").strip() or None
        proj = None
        if payload.get("create_project") or payload.get("project_title") or isinstance(payload.get("project"), dict):
            pbody = dict(payload.get("project") or {}) if isinstance(payload.get("project"), dict) else {}
            if payload.get("project_title") and "title" not in pbody:
                pbody["title"] = payload.get("project_title")
            for k in ("target_dir", "goal", "backend", "model", "base_url"):
                if k in payload and k not in pbody:
                    pbody[k] = payload[k]
            if isinstance(payload.get("config"), dict) and "settings" not in pbody:
                pbody["settings"] = payload["config"]
            proj = self.registry.create_project(pbody)
            explicit_pid = proj["id"]
        elif explicit_pid and explicit_pid != RUN_MAP_UNGROUPED:
            proj = self.registry.get(explicit_pid)
            if proj is None:
                raise ValueError(f"project not found: {explicit_pid}")

        backend = str(payload.get("backend") or (proj or {}).get("backend") or "openai")
        if backend not in ("openai", "anthropic"):
            raise ValueError("backend must be openai | anthropic")
        target_dir = str(payload.get("target_dir") or (proj or {}).get("target_dir") or self.default_target)
        if not Path(target_dir).is_dir():
            raise ValueError(f"target_dir does not exist: {target_dir}")
        goal = str(payload.get("goal") or (proj or {}).get("goal") or DEFAULT_GOAL).strip() or DEFAULT_GOAL
        run_id = f"run_{time.strftime('%H%M%S', time.localtime())}_{_short_token()}"
        run_dir = self.runs_root / run_id

        cfg = dict((proj or {}).get("settings") or {})
        cfg.update(dict(payload.get("config") or {}))
        model = payload.get("model") or (proj or {}).get("model") or None
        cancel_event = threading.Event()
        api_key = str(payload.get("api_key") or "").strip() or None
        base_url = str(payload.get("base_url") or (proj or {}).get("base_url") or "").strip() or None
        backend_obj = None
        if self.backend_factory is not None:
            backend_obj = self.backend_factory(backend, model, api_key, base_url)
        runner = AgentLoopRunner(
            run_id, goal, target_dir, run_dir, backend_name=backend, model=model,
            config=cfg, cancel_event=cancel_event, backend=backend_obj,
            api_key=api_key, base_url=base_url,
            skills_root=self.skills_root, mcp_config=self.mcp_config, plugins_root=self.plugins_root,
        )
        runner.prepare()
        self.registry.assign_new_run(
            run_id,
            {"target_dir": target_dir, "goal": goal, "backend": backend, "model": model or "", "base_url": base_url or "", "settings": cfg},
            explicit_pid=explicit_pid,
        )
        with self._lock:
            self._runners[run_id] = runner

        def work():
            try:
                runner.run()
            except Exception as exc:
                # Best-effort persistence of infrastructure failure.
                try:
                    from .report import build_report
                    store = GraphStore(run_dir / "graph.sqlite3")
                    if store.get_run(run_id) is not None:
                        report = build_report(store, run_id, "incomplete", f"runtime_exception:{type(exc).__name__}: {exc}", "")
                        store.finish_run(run_id, "incomplete", f"runtime_exception:{type(exc).__name__}", report)
                        (run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
                        (run_dir / "report.md").write_text(report["markdown"], encoding="utf-8")
                    store.close()
                except Exception:
                    pass
            finally:
                with self._lock:
                    self._runners.pop(run_id, None)

        t = threading.Thread(target=work, name=f"agentloop-{run_id}", daemon=True)
        with self._lock:
            self._threads[run_id] = t
        t.start()
        return run_id

    def resume_run(self, run_id: str, payload: dict | None = None) -> str:
        payload = payload if isinstance(payload, dict) else {}
        with self._lock:
            if run_id in self._runners:
                raise ValueError("run is still active")
        run_dir = self.runs_root / run_id
        if not (run_dir / "graph.sqlite3").is_file():
            raise ValueError(f"run not found: {run_id}")
        cancel_event = threading.Event()
        runner = AgentLoopRunner.resume_run(
            run_id, runs_root=self.runs_root,
            api_key=str(payload.get("api_key") or "").strip() or None,
            base_url=str(payload.get("base_url") or "").strip() or None,
            config_overrides=dict(payload.get("config") or {}),
        )
        runner.cancel_event = cancel_event
        with self._lock:
            self._runners[run_id] = runner

        def work():
            try:
                runner.resume()
            except Exception as exc:
                try:
                    from .report import build_report
                    store = GraphStore(run_dir / "graph.sqlite3")
                    if store.get_run(run_id) is not None:
                        report = build_report(store, run_id, "incomplete", f"resume_exception:{type(exc).__name__}", "")
                        store.finish_run(run_id, "incomplete", f"resume_exception:{type(exc).__name__}", report)
                        (run_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
                        (run_dir / "report.md").write_text(report["markdown"], encoding="utf-8")
                    store.close()
                except Exception:
                    pass
            finally:
                with self._lock:
                    self._runners.pop(run_id, None)

        t = threading.Thread(target=work, name=f"agentloop-resume-{run_id}", daemon=True)
        with self._lock:
            self._threads[run_id] = t
        t.start()
        return run_id

    def stop_run(self, run_id: str) -> dict:
        with self._lock:
            runner = self._runners.get(run_id)
        if runner is not None:
            runner.stop("cancelled_by_user")
            return {"ok": True, "run_id": run_id, "status": "stopping"}
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if db_path.exists():
            store = GraphStore(db_path)
            try:
                store.mark_stopped(run_id, "cancelled_by_user")
                r = store.get_run(run_id)
                return {"ok": True, "run_id": run_id, "status": r["status"] if r else "unknown"}
            finally:
                store.close()
        return {"ok": False, "error": "run_not_found"}

    def list_runs(self) -> list[dict]:
        active_ids = set()
        with self._lock:
            active_ids = set(self._runners.keys())
        runs_by_id: dict[str, dict] = {}
        for sub in sorted(self.runs_root.iterdir() if self.runs_root.exists() else [], key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)[:80]:
            db_path = sub / "graph.sqlite3"
            if not db_path.is_file():
                continue
            store = GraphStore(db_path)
            try:
                for r in store.list_runs(limit=1):
                    if r["run_id"] not in runs_by_id:
                        if r["status"] == "running" and r["run_id"] not in active_ids:
                            r["status"] = "stopped"
                            r["stop_reason"] = "server_restart_or_orphaned"
                        runs_by_id[r["run_id"]] = r
            finally:
                store.close()
        out = sorted(runs_by_id.values(), key=lambda r: r["created_at"], reverse=True)
        for r in out:
            r["project_id"] = self.registry.project_id_for(r["run_id"])
            st = self._run_stats(r["run_id"], use_cache=False)
            r["tokens"] = int(st.get("tokens") or 0)
            r["wall_time_seconds"] = float(st.get("wall_time_seconds") or 0.0)
            r["coverage_pct"] = float(st.get("coverage_pct") or 0.0)
            r["coverage_code_files_read"] = int(st.get("coverage_code_files_read") or 0)
            r["coverage_code_files_total"] = int(st.get("coverage_code_files_total") or 0)
            r["candidate_counts"] = {k: int(st.get(k) or 0) for k in ("confirmed", "needs_validation", "unverified", "rejected")}
            r["severity_counts"] = dict(st.get("severity_counts") or {})
            r["runtime_validated"] = int(st.get("runtime_validated") or 0)
            r["reviewed"] = int(st.get("reviewed") or 0)
            r["human_confirmed"] = int(st.get("human_confirmed") or 0)
            r["human_false_positive"] = int(st.get("human_false_positive") or 0)
        return out

    def _run_stats(self, run_id: str, use_cache: bool = True) -> dict:
        now = time.time()
        with self._stats_lock:
            hit = self._stats_cache.get(run_id)
            if use_cache and hit and now - hit[0] < 1.5:
                return dict(hit[1])
        db_path = self.runs_root / run_id / "graph.sqlite3"
        empty_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        empty = {"confirmed": 0, "rejected": 0, "unverified": 0, "needs_validation": 0, "candidates": 0,
                 "coverage_pct": 0.0, "agents": 0, "tokens": 0, "coverage_code_files_read": 0,
                 "coverage_code_files_total": 0, "wall_time_seconds": 0.0, "severity_counts": dict(empty_sev),
                 "runtime_validated": 0, "reviewed": 0, "human_confirmed": 0, "human_false_positive": 0}
        if not db_path.exists():
            return empty

        def _sev_from_items(items) -> dict:
            out = dict(empty_sev)
            for it in items:
                sv = str((it or {}).get("severity") or "").strip().lower()
                if sv in out:
                    out[sv] += 1
            return out

        def _review_counts() -> dict:
            p = self.runs_root / run_id / ".human_reviews.json"
            out = {"reviewed": 0, "human_confirmed": 0, "human_false_positive": 0}
            try:
                raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
                revs = raw.get("reviews") if isinstance(raw, dict) else None
                if isinstance(revs, dict):
                    out["reviewed"] = len(revs)
                    for rv in revs.values():
                        v = rv.get("verdict") if isinstance(rv, dict) else None
                        if v == "confirmed_issue":
                            out["human_confirmed"] += 1
                        elif v == "false_positive":
                            out["human_false_positive"] += 1
            except Exception:
                pass
            return out

        store = GraphStore(db_path)
        try:
            r = store.get_run(run_id) or {}
            st = r.get("status")
            rep = r.get("report") if isinstance(r.get("report"), dict) else None
            if rep and st != "running":
                cc = (rep.get("metrics") or {}).get("candidate_counts") or {}
                cov = (rep.get("metrics") or {}).get("coverage") or {}
                tk = (rep.get("metrics") or {}).get("tokens") or {}
                all_items = []
                rt_count = 0
                for arr in (rep.get("findings") or {}).values():
                    if isinstance(arr, list):
                        all_items.extend(x for x in arr if isinstance(x, dict))
                        rt_count += sum(1 for x in arr if isinstance(x, dict) and x.get("runtime_validated") is True)
                stats = {
                    "confirmed": int(cc.get("confirmed") or 0), "rejected": int(cc.get("rejected") or 0),
                    "unverified": int(cc.get("unverified") or 0), "needs_validation": int(cc.get("needs_validation") or 0),
                    "candidates": sum(int(v or 0) for v in cc.values()),
                    "coverage_pct": float(cov.get("coverage_pct") or 0),
                    "coverage_code_files_read": int(cov.get("code_files_read") or 0),
                    "coverage_code_files_total": int(cov.get("code_files_total") or 0),
                    "wall_time_seconds": float((rep.get("metrics") or {}).get("wall_time_seconds") or 0.0),
                    "agents": int((rep.get("metrics") or {}).get("agents_total") or 0),
                    "tokens": int(tk.get("total") or 0),
                    "severity_counts": _sev_from_items(all_items),
                    "runtime_validated": rt_count,
                }
                stats.update(_review_counts())
            else:
                facts = store.list_nodes(run_id, "fact")
                cands = [f for f in facts if f.get("fact_type") == "candidate"]
                req_rec = bool((r.get("config") or {}).get("require_record_review", True))
                counts = {"confirmed": 0, "rejected": 0, "unverified": 0, "needs_validation": 0}
                for c in cands:
                    s = evaluate_candidate(c, facts, req_rec)
                    counts["unverified" if s == "pending_record" else s] = counts.get("unverified" if s == "pending_record" else s, 0) + 1
                read_files, _ = store.coverage_files(run_id)
                manifest = r.get("manifest") or {}
                code_files = [k for k in manifest if Path(k).suffix.lower() in CODE_EXTS]
                cov_pct = round(100.0 * len(set(code_files) & read_files) / len(code_files), 2) if code_files else 0.0
                agents = store.list_nodes(run_id, "agent")
                toks = sum(int((a.get("tokens") or {}).get("total") or 0) for a in agents)
                stats = {
                    **counts, "candidates": len(cands), "coverage_pct": cov_pct,
                    "coverage_code_files_read": len(set(code_files) & read_files),
                    "coverage_code_files_total": len(code_files),
                    "wall_time_seconds": round(max(0.0, float(r.get("finished_at") or time.time()) - float(r.get("created_at") or time.time())), 2),
                    "agents": len(agents), "tokens": toks,
                    "severity_counts": _sev_from_items(c.get("meta") or {} for c in cands),
                    "runtime_validated": sum(1 for f in facts if f.get("fact_type") == "runtime_verification"
                                             and (f.get("meta") or {}).get("runtime_validated") is True),
                }
                stats.update(_review_counts())
        finally:
            store.close()
        with self._stats_lock:
            self._stats_cache[run_id] = (now, dict(stats))
        return stats

    def list_projects(self) -> list[dict]:
        return self.registry.list_projects(self.list_runs(), self._run_stats)

    def get_project(self, pid: str) -> dict | None:
        for p in self.list_projects():
            if p["id"] == pid:
                return p
        return None

    def assign_run(self, run_id: str, project_id: str) -> str:
        if not re.match(r"^[A-Za-z0-9_.-]{1,96}$", str(run_id or "")):
            raise ValueError("invalid run id")
        if not (self.runs_root / run_id / "graph.sqlite3").is_file():
            raise ValueError(f"run not found: {run_id}")
        pid = self.registry.assign_run(run_id, project_id)
        return pid

    def delete_run(self, run_id: str) -> dict:
        """Move a run directory to runs_root/_trash (never hard-delete) and drop its mapping."""
        rid = str(run_id or "")
        if not re.match(r"^[A-Za-z0-9_.-]{1,96}$", rid):
            raise ValueError("invalid run id")
        with self._lock:
            if rid in self._runners:
                raise ValueError("run is still active; stop it first")
            src = self.runs_root / rid
            if not (src / "graph.sqlite3").is_file():
                raise ValueError(f"run not found: {rid}")
            trash = self.runs_root / "_trash"
            trash.mkdir(parents=True, exist_ok=True)
            dst = trash / f"{rid}_{int(time.time())}"
            shutil.move(str(src), str(dst))
            self._threads.pop(rid, None)
            with self._stats_lock:
                self._stats_cache.pop(rid, None)
        self.registry.unassign_run(rid)
        return {"ok": True, "run_id": rid, "moved_to": str(dst.relative_to(self.runs_root))}

    def rerun_run(self, run_id: str, payload: dict | None = None) -> str:
        payload = payload if isinstance(payload, dict) else {}
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.is_file():
            raise ValueError(f"run not found: {run_id}")
        store = GraphStore(db_path)
        try:
            run = store.get_run(run_id)
        finally:
            store.close()
        if not run:
            raise ValueError(f"run not found: {run_id}")
        cfg = dict(run.get("config") or {})
        cfg.update(dict(payload.get("config") or {}))
        pid = self.registry.project_id_for(run_id)
        body = {
            "goal": payload.get("goal") or run.get("goal") or DEFAULT_GOAL,
            "target_dir": run.get("target_dir") or self.default_target,
            "backend": payload.get("backend") or run.get("backend") or "openai",
            "model": payload.get("model") or run.get("model") or "",
            "config": cfg,
        }
        if payload.get("api_key"):
            body["api_key"] = payload["api_key"]
        if payload.get("base_url"):
            body["base_url"] = payload["base_url"]
        if pid and pid != RUN_MAP_UNGROUPED and self.registry.get(pid) is not None:
            body["project_id"] = pid
        return self.start_run(body)

    def run_detail(self, run_id: str) -> dict | None:
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.is_file():
            return None
        store = GraphStore(db_path)
        try:
            run = store.get_run(run_id)
        finally:
            store.close()
        if not run:
            return None
        return {
            "run_id": run_id,
            "goal": run.get("goal") or "",
            "target_dir": run.get("target_dir") or "",
            "snapshot_dir": run.get("snapshot_dir") or "",
            "source_digest": run.get("source_digest") or "",
            "backend": run.get("backend") or "",
            "model": run.get("model") or "",
            "status": run.get("status") or "",
            "stop_reason": run.get("stop_reason"),
            "created_at": run.get("created_at"),
            "updated_at": run.get("updated_at"),
            "finished_at": run.get("finished_at"),
            "config": run.get("config") or {},
            "harness": run.get("harness") or {},
            "manifest_files": len(run.get("manifest") or {}),
            "project_id": self.registry.project_id_for(run_id),
            "has_report": bool(run.get("report")),
        }

    def source_slice(self, run_id: str, file: str, line: int = 1, end_line: int | None = None) -> dict | None:
        detail = self.run_detail(run_id)
        if detail is None:
            return None
        from .source import FrozenSource, SourceAccessError
        db_path = self.runs_root / run_id / "graph.sqlite3"
        store = GraphStore(db_path)
        try:
            run = store.get_run(run_id)
        finally:
            store.close()
        if not run:
            return None
        snap = Path(run.get("snapshot_dir") or "")
        if not snap.is_dir():
            raise ValueError("frozen snapshot missing")
        src = FrozenSource(snap, run.get("manifest") or {}, run.get("source_digest") or "")
        try:
            res = src.read_slice(file, line, end_line, max_lines=200)
        except SourceAccessError as exc:
            raise ValueError(str(exc))
        if not res.get("ok"):
            return res
        res["snapshot_dir"] = str(snap)
        res["source_digest"] = run.get("source_digest") or ""
        res["absolute_path"] = str((snap / res["file"]).resolve())
        res["from_frozen_snapshot"] = True
        return res

    def skill_usage_summary(self) -> dict:
        from .process_view import skill_usage_for_run
        summary: dict[str, dict] = {}
        candidates: list[Path] = []
        if self.runs_root.exists():
            candidates = sorted(self.runs_root.iterdir(), key=lambda p: p.name)
        for sub in candidates:
            db = sub / "graph.sqlite3"
            if not db.is_file():
                continue
            store = GraphStore(db)
            try:
                usage = skill_usage_for_run(store, sub.name)
            except Exception:
                usage = {"loaded": [], "used": []}
            finally:
                store.close()
            for e in usage.get("loaded") or []:
                name = e.get("name") if isinstance(e, dict) else None
                if not name:
                    continue
                row = summary.setdefault(name, {"calls": 0, "tasks": 0, "usage_agents": [], "last_used": None, "loaded_runs": 0, "used_runs": 0, "runs": []})
                row["loaded_runs"] += 1
                row["runs"].append(sub.name)
            for e in usage.get("used") or []:
                name = e.get("name")
                if not name:
                    continue
                row = summary.setdefault(name, {"calls": 0, "tasks": 0, "usage_agents": [], "last_used": None, "loaded_runs": 0, "used_runs": 0, "runs": []})
                row["calls"] += int(e.get("calls") or 0)
                row["loaded_runs"] += 0
                row["used_runs"] += 1
                for aid in e.get("agents") or []:
                    if aid not in row["usage_agents"]:
                        row["usage_agents"].append(aid)
                if e.get("last_used"):
                    row["last_used"] = max(float(row["last_used"] or 0), float(e["last_used"]))
                if sub.name not in row["runs"]:
                    row["runs"].append(sub.name)
        for row in summary.values():
            row["tasks"] = row.get("used_runs") or 0
            row["runs"] = sorted(set(row.get("runs") or []))
        return summary

    def graph(self, run_id: str, since_seq: int = 0) -> dict | None:
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            snap = store.snapshot(run_id, since_seq=since_seq)
            if snap is not None:
                snap["run"].pop("report", None)  # keep graph polling payload lean
            return snap
        finally:
            store.close()

    def events(self, run_id: str, since_seq: int = 0, limit: int = 500) -> dict | None:
        """Forward-paged raw event ledger for transcript/log views (incremental, no truncation gap)."""
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            limit = max(1, min(int(limit), 1000))
            ev = store.events_since(run_id, since_seq)
            return {"events": ev[:limit], "latest_seq": store.latest_seq(), "has_more": len(ev) > limit}
        finally:
            store.close()

    def report(self, run_id: str) -> dict | None:
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            r = store.get_run(run_id)
            if not r:
                return None
            rep = r.get("report")
            if isinstance(rep, dict):
                # Backward-compatible enrichment for reports created before read_code_files existed;
                # returned copy only, stored report is never rewritten.
                cov = ((rep.get("metrics") or {}).get("coverage") or {}) if isinstance(rep.get("metrics"), dict) else {}
                if isinstance(cov, dict) and "read_code_files" not in cov:
                    try:
                        manifest = r.get("manifest") or {}
                        code_files = sorted(rel for rel in manifest if Path(rel).suffix.lower() in CODE_EXTS)
                        read_files, _ = store.coverage_files(run_id)
                        read_code = sorted(set(code_files) & read_files)
                        rep = json.loads(json.dumps(rep, ensure_ascii=False))
                        rep.setdefault("metrics", {}).setdefault("coverage", {})["read_code_files"] = read_code
                        if "coverage" in rep and isinstance(rep["coverage"], dict):
                            rep["coverage"]["read_code_files"] = read_code
                    except Exception:
                        pass
            return rep
        finally:
            store.close()

    def coverage_ledger(self, run_id: str) -> dict | None:
        """Build the live deterministic coverage ledger; also validate the stored artifact if present."""
        from .coverage_ledger import LEDGER_FILENAME, build_coverage_ledger, validate_ledger_against_run
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            run = store.get_run(run_id)
            if not run:
                return None
            ledger = build_coverage_ledger(store, run_id)
            stored_path = self.runs_root / run_id / LEDGER_FILENAME
            if stored_path.is_file():
                try:
                    stored = json.loads(stored_path.read_text(encoding="utf-8"))
                    sval = validate_ledger_against_run(stored, store, run_id, fresh=ledger)
                    ledger["stored"] = {
                        "present": True,
                        "valid": bool(sval.get("valid")),
                        "error_count": len(sval.get("errors") or []),
                        "errors": (sval.get("errors") or [])[:10],
                        "path": LEDGER_FILENAME,
                    }
                except Exception as exc:
                    ledger["stored"] = {
                        "present": True, "valid": False, "error_count": 1,
                        "errors": [{"code": "invalid_stored_ledger", "detail": str(exc)}],
                        "path": LEDGER_FILENAME,
                    }
            else:
                ledger["stored"] = {"present": False, "valid": None, "error_count": 0, "errors": [], "path": LEDGER_FILENAME}
            return ledger
        finally:
            store.close()

    def process(self, run_id: str) -> dict | None:
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            return build_process_payload(store, run_id)
        finally:
            store.close()

    def replay(self, run_id: str) -> dict | None:
        db_path = self.runs_root / run_id / "graph.sqlite3"
        if not db_path.exists():
            return None
        store = GraphStore(db_path)
        try:
            return build_replay_payload(store, run_id)
        finally:
            store.close()

    def artifact(self, run_id: str, sha256: str) -> bytes | None:
        import re as _re
        if not _re.match(r"^[A-Za-z0-9_-]{1,80}$", str(run_id or "")):
            return None
        if not (self.runs_root / run_id / "graph.sqlite3").is_file():
            return None
        from .sandbox.artifacts import ArtifactError, ArtifactStore
        try:
            return ArtifactStore(self.runs_root / run_id / "artifacts").get_bytes(sha256)
        except ArtifactError:
            return None


def _short_token() -> str:
    import uuid
    return uuid.uuid4().hex[:6]


MAX_REQUEST_BODY_BYTES = 1_000_000

SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
     "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; "
     "base-uri 'none'; frame-ancestors 'none'"),
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

STATIC_FILES = {
    "/static/boot.js": ("boot.js", "text/javascript; charset=utf-8"),
    "/static/audit-radial.js": ("audit-radial.js", "text/javascript; charset=utf-8"),
    "/static/shell.css": ("shell.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/ui.js": ("ui.js", "text/javascript; charset=utf-8"),
    "/static/views/auth.js": ("views/auth.js", "text/javascript; charset=utf-8"),
    "/static/views/overview.js": ("views/overview.js", "text/javascript; charset=utf-8"),
    "/static/views/radial.js": ("views/radial.js", "text/javascript; charset=utf-8"),
    "/static/views/workbench.js": ("views/workbench.js", "text/javascript; charset=utf-8"),
    "/static/views/run.js": ("views/run.js", "text/javascript; charset=utf-8"),
    "/static/views/compare.js": ("views/compare.js", "text/javascript; charset=utf-8"),
    "/static/views/findings.js": ("views/findings.js", "text/javascript; charset=utf-8"),
    "/static/views/settings.js": ("views/settings.js", "text/javascript; charset=utf-8"),
    "/static/views/tools.js": ("views/tools.js", "text/javascript; charset=utf-8"),
    "/static/views/skills.js": ("views/skills.js", "text/javascript; charset=utf-8"),
    "/static/views/extensions.js": ("views/extensions.js", "text/javascript; charset=utf-8"),
}


def _prepare_project_body(raw_body: dict, manager: RunManager) -> dict:
    body = dict(raw_body or {}) if isinstance(raw_body, dict) else {}
    gh = str(body.pop("github_url", "") or "").strip()
    if gh:
        cloned = clone_github_repo(gh, manager.repos_root)
        body["target_dir"] = cloned["target_dir"]
        body["repo_url"] = cloned["repo_url"]
        if not str(body.get("title") or "").strip():
            body["title"] = cloned["title"]
    return body


def _provider_health() -> dict:
    base = (os.environ.get("OPENAI_BASE_URL") or os.environ.get("HARNESS_BASE_URL") or DEFAULT_OPENAI_BASE_URL).rstrip("/")
    model = os.environ.get("OPENAI_MODEL") or os.environ.get("HARNESS_MODEL") or DEFAULT_OPENAI_MODEL
    key = os.environ.get("OPENAI_API_KEY") or os.environ.get("HARNESS_API_KEY") or ""
    try:
        host = urllib.parse.urlparse(base).hostname or ""
    except ValueError:
        host = ""
    if not key and host in ("127.0.0.1", "localhost", "::1"):
        key = DEFAULT_LOCAL_GATEWAY_API_KEY
    url = base + "/models"
    t0 = time.monotonic()
    out = {"backend": "openai", "base_url": base, "model": model, "effective_model": model,
           "gateway_url": url, "reachable": False, "status": None, "latency_ms": None, "error": None}
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        if key:
            req.add_header("Authorization", "Bearer " + key)
        with urllib.request.urlopen(req, timeout=2.5) as r:
            out["status"] = int(r.status)
            out["reachable"] = 200 <= int(r.status) < 500
    except urllib.error.HTTPError as exc:
        out["status"] = int(exc.code)
        out["reachable"] = False
        out["error"] = f"HTTP {exc.code}"
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
    return out


def make_handler(
    manager: RunManager, auth: AuthManager | None = None,
    cap_store: CapabilityStore | None = None, skill_store: SkillStore | None = None,
    allowed_hosts: tuple[str, ...] | list[str] | None = None,
    plugins_root: str | Path | None = None, mcp_config: str | Path | None = None,
):
    allowed_host_set = set(_LOOPBACK_HOSTS)
    for h in (allowed_hosts or ()):
        if str(h).strip():
            allowed_host_set.add(str(h).strip().lower())
    for h in str(os.environ.get("AGENTLOOP_ALLOWED_HOSTS", "")).split(","):
        if h.strip():
            allowed_host_set.add(h.strip().lower())
    static_root = Path(__file__).resolve().parent / "static"
    static_index = static_root / "index.html"
    auth_mgr = auth or AuthManager(manager.runs_root, enabled=False)
    cap_store = cap_store or CapabilityStore(manager.runs_root)
    skill_store = skill_store or SkillStore(Path(__file__).resolve().parent.parent / "skills")
    write_rate_lock = threading.Lock()
    write_rate_hits: dict[str, list[float]] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def end_headers(self):
            # Applied to every response path (JSON, HTML, static, redirects, errors).
            for hk, hv in SECURITY_HEADERS:
                self.send_header(hk, hv)
            super().end_headers()

        def _host_allowed(self) -> bool:
            raw = (self.headers.get("Host") or "").strip().lower()
            if not raw:
                return False
            if raw.startswith("["):
                end = raw.find("]")
                if end < 0:
                    return False
                hostname = raw[1:end]
            else:
                hostname = raw.rsplit(":", 1)[0]
            return hostname in allowed_host_set

        def _require_host(self) -> bool:
            if self._host_allowed():
                return True
            self._json(400, {"detail": "invalid Host header"})
            return False

        # ---- auth helpers ----
        def _session_token(self) -> str | None:
            authz = (self.headers.get("Authorization") or "").strip()
            if authz.lower().startswith("bearer "):
                tok = authz[7:].strip()
                if tok:
                    return tok
            raw_cookie = self.headers.get("Cookie") or ""
            if raw_cookie:
                try:
                    jar = SimpleCookie()
                    jar.load(raw_cookie)
                    if COOKIE_NAME in jar:
                        return jar[COOKIE_NAME].value
                except Exception:
                    return None
            return None

        def _claims(self) -> dict | None:
            if not auth_mgr.enabled:
                return {"sub": "admin", "enabled": False}
            return auth_mgr.verify_token(self._session_token())

        def _gate_api(self, path: str) -> bool:
            if not auth_mgr.enabled:
                return True
            if path in ("/api/health", "/api/auth/status", "/api/auth/init", "/api/auth/login"):
                return True
            if self._claims() is None:
                self._json(401, {"detail": "authentication required"})
                return False
            return True

        def _cookie_header(self, token: str | None, max_age: int = 0) -> str:
            base = f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" if not token else (
                f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={int(max_age)}"
            )
            if str(os.environ.get("AGENTLOOP_COOKIE_SECURE", "")).strip().lower() in ("1", "true", "yes", "on"):
                base += "; Secure"
            return base

        def _serve_html(self, fp: Path) -> None:
            if not fp.is_file():
                self._json(404, {"detail": "not found"})
                return
            data = fp.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _json(self, code: int, obj, headers: dict | None = None) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, MAX_REQUEST_BODY_BYTES))
            return json.loads(raw.decode("utf-8"))

        def _guard_mutation(self) -> bool:
            """Block cross-site browser CSRF, non-JSON bodies and oversized payloads."""
            origin = (self.headers.get("Origin") or "").strip()
            if origin:
                op = urllib.parse.urlparse(origin)
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if op.scheme not in ("http", "https") or (op.netloc or "").lower() != host_hdr:
                    self._json(403, {"detail": "cross-origin mutation rejected"})
                    return False
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._json(400, {"detail": "invalid Content-Length"})
                return False
            if length < 0:
                self._json(400, {"detail": "invalid Content-Length"})
                return False
            if length > MAX_REQUEST_BODY_BYTES:
                self._json(413, {"detail": f"request body too large (max {MAX_REQUEST_BODY_BYTES} bytes)"})
                return False
            if length > 0 and "application/json" not in (self.headers.get("Content-Type") or "").lower():
                self._json(415, {"detail": "Content-Type must be application/json"})
                return False
            # SEC8: per-IP write rate limit (login keeps its dedicated persistent limiter).
            parsed_path = urllib.parse.urlparse(self.path).path
            if parsed_path != "/api/auth/login":
                try:
                    limit = int(os.environ.get("AGENTLOOP_WRITE_RATE_PER_MIN", "120"))
                except ValueError:
                    limit = 120
                if limit > 0:
                    ip = (self.client_address[0] if self.client_address else "") or "unknown"
                    now = time.time()
                    with write_rate_lock:
                        hits = [t for t in write_rate_hits.get(ip, []) if now - t < 60.0]
                        if len(hits) >= limit:
                            write_rate_hits[ip] = hits
                            self._json(429, {"detail": "write rate limit exceeded"}, headers={"Retry-After": "60"})
                            return False
                        hits.append(now)
                        write_rate_hits[ip] = hits
            return True

        def do_GET(self):
            if not self._require_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if path in ("/", "/index.html"):
                self._serve_html(static_index)
                return
            if path in ("/workbench", "/workbench.html"):
                # Workbench merged into the single console shell: legacy links redirect
                # to the matching in-console route (deep links preserved).
                if auth_mgr.enabled and auth_mgr.initialized and self._claims() is None:
                    target = "/#/login"
                elif (qs.get("run") or [""])[0].strip():
                    target = "/#/runs/" + urllib.parse.quote((qs.get("run") or [""])[0].strip(), safe="") + "?tab=graph"
                elif (qs.get("project") or [""])[0].strip():
                    target = "/#/workbench?project=" + urllib.parse.quote((qs.get("project") or [""])[0].strip(), safe="") + "&tab=graph"
                else:
                    target = "/#/workbench"
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path in STATIC_FILES:
                rel, ctype = STATIC_FILES[path]
                fp = static_root / rel
                data = fp.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(data)
                return
            if path.startswith("/api/") and not self._gate_api(path):
                return
            if path == "/api/auth/status":
                self._json(200, {"auth": auth_mgr.status(self._claims())})
                return
            if path == "/api/auth/sessions":
                if auth_mgr.enabled and self._claims() is None:
                    self._json(401, {"detail": "authentication required"})
                    return
                self._json(200, {"sessions": auth_mgr.list_sessions() if auth_mgr.enabled else []})
                return
            if path == "/api/agents":
                from .runtime import ROLE_DESCRIPTIONS, SPAWNABLE_ROLES, SYSTEM_BASE
                self._json(200, {
                    "roles": [
                        {"role": k, "description": v, "spawnable": k in SPAWNABLE_ROLES}
                        for k, v in ROLE_DESCRIPTIONS.items()
                    ],
                    "spawnable_roles": list(SPAWNABLE_ROLES),
                    "system_base": SYSTEM_BASE,
                    "editable": False,
                    "note": "Roles and tool policies are code-defined in runtime.py; the console is read-only.",
                })
                return
            if path == "/api/tools":
                catalog = build_tool_catalog()
                overrides = cap_store.tool_overrides()
                self._json(200, {
                    "tools": [effective_tool_entry(t, overrides) for t in catalog],
                    "roles": catalog_roles(),
                    "editable": ["description", "params.description", "params.default (scalar only)"],
                    "note": "key/handler/role matrix/schema structure are fixed in runtime.py; edits apply to newly started runs.",
                })
                return
            if path == "/api/capabilities/audit":
                try:
                    limit = int((qs.get("limit") or ["50"])[0])
                except ValueError:
                    self._json(400, {"detail": "limit must be an integer"})
                    return
                self._json(200, {"events": cap_store.audit(limit)})
                return
            if path == "/api/skills":
                skills = skill_store.list_skills()
                try:
                    usage = manager.skill_usage_summary()
                except Exception:
                    usage = {}
                for s in skills:
                    u = usage.get(s.get("name"), {})
                    s["calls"] = int(u.get("calls") or 0)
                    s["tasks"] = int(u.get("tasks") or 0)
                    s["usage_agents"] = list(u.get("usage_agents") or [])
                    s["last_used"] = u.get("last_used")
                    s["loaded_runs"] = int(u.get("loaded_runs") or 0)
                    s["used_runs"] = int(u.get("used_runs") or 0)
                    s["usage_runs"] = list(u.get("runs") or [])
                self._json(200, {"skills": skills, "missing": [], "usage_source": "run events + skills_attribution.json"})
                return
            if path == "/api/extensions":
                from .extensions import extension_overview
                self._json(200, extension_overview(
                    manager.runs_root, skills_root=skill_store.root,
                    plugins_root=plugins_root if plugins_root is not None else manager.plugins_root,
                    mcp_config=mcp_config if mcp_config is not None else manager.mcp_config,
                    auth_enabled=auth_mgr.enabled,
                ))
                return
            if path.startswith("/api/extensions/plugins/"):
                from .extensions import ExtensionError, plugin_detail
                name = urllib.parse.unquote(path[len("/api/extensions/plugins/"):]).strip("/")
                if not name or "/" in name:
                    self._json(404, {"detail": "not found"})
                    return
                try:
                    self._json(200, plugin_detail(
                        manager.runs_root,
                        plugins_root if plugins_root is not None else manager.plugins_root, name,
                    ))
                except ExtensionError as exc:
                    self._json(exc.status, {"detail": exc.detail})
                return
            if path == "/api/skills/missing":
                self._json(200, {"missing": []})
                return
            if path == "/api/memory":
                mem = MemoryStore(manager.runs_root)
                try:
                    status = (qs.get("status") or [None])[0]
                    kind = (qs.get("kind") or [None])[0]
                    scope = (qs.get("scope") or [None])[0]
                    try:
                        limit = int((qs.get("limit") or ["100"])[0])
                    except ValueError:
                        limit = 100
                    self._json(200, {
                        "memories": mem.list(scope=scope, kind=kind, status=status, limit=limit),
                        "stats": mem.stats(),
                        "audit": mem.audit_log(50),
                        "note": "Memory is NOT_EVIDENCE history; target-scoped rows are only recalled by runs with the same source_digest.",
                    })
                finally:
                    mem.close()
                return
            if path.startswith("/api/skills/"):
                parts = [urllib.parse.unquote(x) for x in path[len("/api/skills/"):].split("/")]
                name = parts[0] if parts else ""
                try:
                    if len(parts) == 2 and parts[1] == "files":
                        self._json(200, {"files": skill_store.list_files(name)})
                    elif len(parts) >= 3 and parts[1] == "files":
                        rel = "/".join(parts[2:])
                        self._json(200, skill_store.read_file(name, rel))
                    else:
                        self._json(404, {"detail": "not found"})
                except CapabilityError as exc:
                    self._json(exc.status, {"detail": exc.detail})
                return
            if path == "/api/health":
                self._json(200, {"ok": True})
                return
            if path == "/api/sandbox/doctor":
                from .sandbox import doctor
                try:
                    rep = doctor()
                    self._json(200, rep)
                except Exception as exc:
                    self._json(503, {"ok": False, "detail": f"{type(exc).__name__}: {exc}"})
                return
            if path == "/api/config":
                has_openai = bool(os.environ.get("OPENAI_API_KEY") or os.environ.get("HARNESS_API_KEY"))
                has_anthropic = bool(os.environ.get("ANTHROPIC_API_KEY"))
                default_openai_model = os.environ.get("OPENAI_MODEL") or os.environ.get("HARNESS_MODEL") or DEFAULT_OPENAI_MODEL
                self._json(200, {
                    "default_goal": DEFAULT_GOAL,
                    "default_target": manager.default_target,
                    "openai_base_url": os.environ.get("OPENAI_BASE_URL") or os.environ.get("HARNESS_BASE_URL") or DEFAULT_OPENAI_BASE_URL,
                    "default_openai_model": default_openai_model,
                    "openai_env_key_present": has_openai,
                    "model_presets": [
                        {"id": "kimi-magpie", "label": "kimi/k3.2-flash · magpie 网关", "backend": "openai", "model": "kimi/k3.2-flash", "base_url": DEFAULT_OPENAI_BASE_URL},
                    ],
                    "backends": [
                        {"id": "openai", "label": "OpenAI 兼容 API", "available": True, "env_key_present": has_openai},
                        {"id": "anthropic", "label": "Anthropic API", "available": True, "env_key_present": has_anthropic},
                    ],
                })
                return
            if path == "/api/providers/health":
                self._json(200, _provider_health())
                return
            if path == "/api/compare":
                a_id = str((qs.get("run_a") or qs.get("a") or [""])[0] or "").strip()
                b_id = str((qs.get("run_b") or qs.get("b") or [""])[0] or "").strip()
                if not a_id or not b_id:
                    self._json(400, {"detail": "run_a and run_b are required"})
                    return
                ra, rb = manager.report(a_id), manager.report(b_id)
                if ra is None or rb is None:
                    self._json(404, {"detail": "one or both reports not ready"})
                    return
                from .compare import compare_reports
                self._json(200, compare_reports(ra, rb, a_id, b_id))
                return
            if path == "/api/runs":
                self._json(200, {"runs": manager.list_runs()})
                return
            if path == "/api/projects":
                self._json(200, {"projects": manager.list_projects()})
                return
            if path == "/api/fs/list":
                try:
                    raw_dir = (qs.get("path") or [""])[0]
                    show_hidden = (qs.get("show_hidden") or ["0"])[0] in ("1", "true", "True")
                    data = list_directories(raw_dir, manager.default_target, show_hidden=show_hidden)
                    data["default_target"] = manager.default_target
                    self._json(200, data)
                except FsPickerError as exc:
                    self._json(exc.status, {"detail": exc.message, "fallback": exc.fallback})
                except Exception as exc:
                    self._json(500, {"detail": f"{type(exc).__name__}: {exc}"})
                return
            if path.startswith("/api/projects/"):
                parts = path.strip("/").split("/")
                pid = parts[2] if len(parts) >= 3 else ""
                if len(parts) == 3:
                    p = manager.get_project(pid)
                    self._json(200 if p is not None else 404, {"project": p} if p is not None else {"detail": "project not found"})
                    return
            if path.startswith("/api/runs/"):
                parts = path.strip("/").split("/")
                run_id = parts[2] if len(parts) >= 3 else ""
                if len(parts) == 3:
                    detail = manager.run_detail(run_id)
                    if detail is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, {"run": detail})
                    return
                if len(parts) == 4 and parts[3] == "reviews":
                    from .reviews import HumanReviewStore, ReviewError
                    try:
                        self._json(200, HumanReviewStore(manager.runs_root).list(run_id))
                    except ReviewError as exc:
                        self._json(exc.status, {"detail": exc.detail})
                    return
                if len(parts) == 4 and parts[3] == "source":
                    file = str((qs.get("file") or [""])[0] or "")
                    try:
                        line = int((qs.get("line") or qs.get("start_line") or ["1"])[0])
                        end_raw = (qs.get("end") or qs.get("end_line") or [None])[0]
                        end = int(end_raw) if end_raw not in (None, "") else None
                    except ValueError:
                        self._json(400, {"detail": "line and end must be integers"})
                        return
                    if not file:
                        self._json(400, {"detail": "file is required"})
                        return
                    try:
                        res = manager.source_slice(run_id, file, line, end)
                    except ValueError as exc:
                        self._json(400, {"detail": str(exc)})
                        return
                    if res is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200 if res.get("ok", True) else 404, res)
                    return
                if len(parts) == 4 and parts[3] == "graph":
                    since_seq = int((qs.get("since_seq") or ["0"])[0])
                    snap = manager.graph(run_id, since_seq)
                    if snap is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, snap)
                    return
                if len(parts) == 4 and parts[3] == "report":
                    rep = manager.report(run_id)
                    if rep is None:
                        self._json(404, {"detail": "report not ready"})
                    else:
                        self._json(200, rep)
                    return
                if len(parts) == 4 and parts[3] == "coverage-ledger":
                    led = manager.coverage_ledger(run_id)
                    if led is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, led)
                    return
                if len(parts) == 4 and parts[3] == "events":
                    try:
                        since_seq = int((qs.get("since_seq") or ["0"])[0])
                        limit = int((qs.get("limit") or ["500"])[0])
                    except ValueError:
                        self._json(400, {"detail": "since_seq and limit must be integers"})
                        return
                    data = manager.events(run_id, since_seq=since_seq, limit=limit)
                    if data is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, data)
                    return
                if len(parts) == 4 and parts[3] == "process":
                    proc = manager.process(run_id)
                    if proc is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, proc)
                    return
                if len(parts) == 4 and parts[3] == "replay":
                    rep = manager.replay(run_id)
                    if rep is None:
                        self._json(404, {"detail": "run not found"})
                    else:
                        self._json(200, rep)
                    return
                if len(parts) == 5 and parts[3] == "artifact":
                    data = manager.artifact(run_id, parts[4])
                    if data is None:
                        self._json(404, {"detail": "artifact not found"})
                        return
                    ctype = "application/octet-stream"
                    try:
                        text = data.decode("utf-8")
                        json.loads(text)
                        ctype = "application/json; charset=utf-8"
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        try:
                            data.decode("utf-8")
                            ctype = "text/plain; charset=utf-8"
                        except UnicodeDecodeError:
                            pass
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(data)
                    return
            self._json(404, {"detail": "not found"})

        def do_POST(self):
            if not self._require_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._guard_mutation():
                return
            if path.startswith("/api/auth/"):
                try:
                    if path == "/api/auth/init":
                        body = self._read_json()
                        res = auth_mgr.init_password(str(body.get("token") or ""), body.get("password"))
                        self._json(200, res)
                        return
                    if path == "/api/auth/login":
                        body = self._read_json()
                        ip = self.client_address[0] if self.client_address else ""
                        res = auth_mgr.login(body.get("password"), ip=ip, username=str(body.get("username") or "admin"))
                        self._json(200, {"ok": True, **res}, headers={"Set-Cookie": self._cookie_header(res["token"], res.get("expires_at", 0) and max(0, int(res["expires_at"] - time.time())))})
                        return
                    if path == "/api/auth/logout":
                        auth_mgr.logout(self._session_token())
                        self._json(200, {"ok": True}, headers={"Set-Cookie": self._cookie_header(None)})
                        return
                    if path == "/api/auth/revoke-all":
                        auth_mgr.revoke_all()
                        self._json(200, {"ok": True, "revoked_all": True}, headers={"Set-Cookie": self._cookie_header(None)})
                        return
                    if path == "/api/auth/change-password":
                        body = self._read_json()
                        ip = self.client_address[0] if self.client_address else ""
                        res = auth_mgr.change_password(
                            self._session_token(), body.get("current_password"), body.get("new_password"), ip=ip,
                        )
                        self._json(200, {"ok": True, **res}, headers={"Set-Cookie": self._cookie_header(res["token"], max(0, int(res["expires_at"] - time.time())))})
                        return
                    self._json(404, {"detail": "not found"})
                    return
                except AuthError as exc:
                    self._json(exc.status, {"detail": exc.detail})
                    return
                except json.JSONDecodeError:
                    self._json(400, {"detail": "invalid JSON body"})
                    return
            if path.startswith("/api/") and not self._gate_api(path):
                return
            try:
                if path.startswith("/api/extensions/mcp/") and path.endswith("/reset"):
                    from .extensions import ExtensionError, reset_mcp_override
                    name = urllib.parse.unquote(path[len("/api/extensions/mcp/"): -len("/reset")]).strip("/")
                    if not name or "/" in name:
                        self._json(404, {"detail": "not found"})
                        return
                    try:
                        res = reset_mcp_override(
                            manager.runs_root, name, skills_root=skill_store.root,
                            plugins_root=plugins_root if plugins_root is not None else manager.plugins_root,
                            mcp_config=mcp_config if mcp_config is not None else manager.mcp_config,
                        )
                    except ExtensionError as exc:
                        self._json(exc.status, {"detail": exc.detail})
                        return
                    cap_store.record_audit("mcp", name, "reset", "", actor="console")
                    self._json(200, res)
                    return
                if path.startswith("/api/extensions/plugins/"):
                    from .extensions import ExtensionError, trust_plugin, untrust_plugin
                    parts = [urllib.parse.unquote(x) for x in path[len("/api/extensions/plugins/"):].split("/")]
                    if len(parts) == 2 and parts[0] and "/" not in parts[0] and parts[1] in ("trust", "untrust"):
                        name = parts[0]
                        pr = plugins_root if plugins_root is not None else manager.plugins_root
                        try:
                            if parts[1] == "trust":
                                body = self._read_json()
                                expected = str(body.get("sha256") or "") if isinstance(body, dict) else ""
                                res = trust_plugin(manager.runs_root, pr, name, expected, auth_enabled=auth_mgr.enabled)
                                cap_store.record_audit("plugin", name, "trust", res.get("sha256", ""), actor="console")
                            else:
                                res = untrust_plugin(manager.runs_root, pr, name, auth_enabled=auth_mgr.enabled)
                                if res.get("removed"):
                                    cap_store.record_audit("plugin", name, "untrust", "", actor="console")
                        except ExtensionError as exc:
                            self._json(exc.status, {"detail": exc.detail})
                            return
                        self._json(200, res)
                        return
                if path == "/api/skills":
                    body = self._read_json()
                    if not isinstance(body, dict):
                        raise CapabilityError(400, "JSON object body required")
                    mcps = body.get("mcps") or []
                    if isinstance(mcps, str):
                        mcps = [x.strip() for x in mcps.split(",") if x.strip()]
                    res = skill_store.create_skill(
                        body.get("name"), body.get("description"), body.get("license") or "",
                        body.get("compatibility") or "", mcps, body.get("instructions") or "",
                    )
                    cap_store.record_audit("skill", res["name"], "create", "")
                    self._json(201, res)
                    return
                if path.startswith("/api/memory/") and path.endswith("/retire"):
                    mid = urllib.parse.unquote(path[len("/api/memory/"): -len("/retire")]).strip("/")
                    body = self._read_json()
                    body = body if isinstance(body, dict) else {}
                    mem = MemoryStore(manager.runs_root)
                    try:
                        row = mem.retire(mid, reason=str(body.get("reason") or "")[:200], actor="console")
                    finally:
                        mem.close()
                    if row is None:
                        self._json(404, {"detail": f"memory not found: {mid}"})
                        return
                    self._json(200, {"ok": True, "memory": row})
                    return
                if path.startswith("/api/tools/") and path.endswith("/reset"):
                    key = urllib.parse.unquote(path[len("/api/tools/"): -len("/reset")]).strip("/")
                    base = next((t for t in build_tool_catalog() if t["key"] == key), None)
                    if base is None:
                        self._json(404, {"detail": f"tool not found: {key}"})
                        return
                    cap_store.reset_tool_override(key)
                    self._json(200, {"ok": True, "tool": effective_tool_entry(base, cap_store.tool_overrides())})
                    return
                if path == "/api/runs":
                    payload = self._read_json()
                    run_id = manager.start_run(payload)
                    self._json(201, {"run_id": run_id, "project_id": manager.registry.project_id_for(run_id), "ok": True})
                    return
                if path == "/api/projects":
                    body = _prepare_project_body(self._read_json(), manager)
                    proj = manager.registry.create_project(body)
                    self._json(201, {"project": proj, "ok": True})
                    return
                if path == "/api/fs/pick-dir":
                    try:
                        body = self._read_json()
                        res = pick_directory_native(str(body.get("default_path") or ""))
                        self._json(200, res)
                    except FsPickerError as exc:
                        self._json(exc.status, {"detail": exc.message, "fallback": exc.fallback})
                    except json.JSONDecodeError:
                        self._json(400, {"detail": "invalid JSON body"})
                    except Exception as exc:
                        self._json(500, {"detail": f"{type(exc).__name__}: {exc}"})
                    return
                if path.startswith("/api/projects/"):
                    parts = path.strip("/").split("/")
                    pid = parts[2] if len(parts) >= 3 else ""
                    sub = parts[3] if len(parts) >= 4 else ""
                    if len(parts) == 3:
                        p = manager.registry.update_project(pid, _prepare_project_body(self._read_json(), manager))
                        if p is None:
                            self._json(404, {"detail": "project not found"})
                        else:
                            self._json(200, {"project": p, "ok": True})
                        return
                    if sub == "runs":
                        payload = self._read_json()
                        payload["project_id"] = pid
                        run_id = manager.start_run(payload)
                        self._json(201, {"run_id": run_id, "project_id": pid, "ok": True})
                        return
                    if sub == "update":
                        p = manager.registry.update_project(pid, _prepare_project_body(self._read_json(), manager))
                        if p is None:
                            self._json(404, {"detail": "project not found"})
                        else:
                            self._json(200, {"project": p, "ok": True})
                        return
                    if sub == "delete":
                        ok = manager.registry.delete_project(pid)
                        self._json(200 if ok else 404, {"ok": ok})
                        return
                if path.startswith("/api/runs/") and path.endswith("/resume"):
                    run_id = path.strip("/").split("/")[2]
                    body = self._read_json()
                    rid = manager.resume_run(run_id, body if isinstance(body, dict) else {})
                    self._json(202, {"ok": True, "run_id": rid, "status": "resuming"})
                    return
                if path.startswith("/api/runs/") and path.endswith("/rerun"):
                    run_id = path.strip("/").split("/")[2]
                    body = self._read_json()
                    rid = manager.rerun_run(run_id, body if isinstance(body, dict) else {})
                    self._json(201, {"ok": True, "run_id": rid, "project_id": manager.registry.project_id_for(rid), "rerun_of": run_id})
                    return
                if path.startswith("/api/runs/") and path.endswith("/assign"):
                    run_id = path.strip("/").split("/")[2]
                    body = self._read_json()
                    if not isinstance(body, dict):
                        self._json(400, {"detail": "JSON object body required"})
                        return
                    pid = manager.assign_run(run_id, str(body.get("project_id") or ""))
                    self._json(200, {"ok": True, "run_id": run_id, "project_id": pid})
                    return
                if path.startswith("/api/runs/") and path.endswith("/stop"):
                    run_id = path.strip("/").split("/")[2]
                    res = manager.stop_run(run_id)
                    self._json(200 if res.get("ok") else 404, res)
                    return
                self._json(404, {"detail": "not found"})
            except GitSourceError as exc:
                self._json(exc.status, {"detail": exc.message})
            except CapabilityError as exc:
                self._json(exc.status, {"detail": exc.detail})
            except ValueError as exc:
                self._json(400, {"detail": str(exc)})
            except Exception as exc:
                self._json(500, {"detail": f"{type(exc).__name__}: {exc}"})

        def do_PUT(self):
            if not self._require_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._guard_mutation():
                return
            if path.startswith("/api/") and not self._gate_api(path):
                return
            try:
                if path.startswith("/api/runs/") and "/reviews/" in path:
                    from .reviews import HumanReviewStore, ReviewError
                    parts = path.strip("/").split("/")
                    if len(parts) == 5 and parts[3] == "reviews":
                        run_id, fact_id = parts[2], urllib.parse.unquote(parts[4])
                        try:
                            body = self._read_json()
                            if not isinstance(body, dict):
                                raise ReviewError(400, "JSON object body required")
                            entry = HumanReviewStore(manager.runs_root).put(run_id, fact_id, body.get("verdict"), body.get("note") or "")
                            self._json(200, {"ok": True, "review": entry})
                        except ReviewError as exc:
                            self._json(exc.status, {"detail": exc.detail})
                        return
                if path.startswith("/api/extensions/mcp/"):
                    from .extensions import ExtensionError, update_mcp_override
                    name = urllib.parse.unquote(path[len("/api/extensions/mcp/"):]).strip("/")
                    if not name or "/" in name:
                        self._json(404, {"detail": "not found"})
                        return
                    body = self._read_json()
                    try:
                        res = update_mcp_override(
                            manager.runs_root, name, body, skills_root=skill_store.root,
                            plugins_root=plugins_root if plugins_root is not None else manager.plugins_root,
                            mcp_config=mcp_config if mcp_config is not None else manager.mcp_config,
                        )
                    except ExtensionError as exc:
                        self._json(exc.status, {"detail": exc.detail})
                        return
                    cap_store.record_audit(
                        "mcp", name, "update",
                        json.dumps({"fields": res.get("changed_fields") or []}, ensure_ascii=False),
                        actor="console",
                    )
                    self._json(200, res)
                    return
                if path.startswith("/api/tools/"):
                    key = urllib.parse.unquote(path[len("/api/tools/"):]).strip("/")
                    if not key or "/" in key:
                        self._json(404, {"detail": "not found"})
                        return
                    base = next((t for t in build_tool_catalog() if t["key"] == key), None)
                    if base is None:
                        self._json(404, {"detail": f"tool not found: {key}"})
                        return
                    body = self._read_json()
                    if not isinstance(body, dict):
                        raise CapabilityError(400, "JSON object body required")
                    desc_in = body["description"] if "description" in body else base["description"]
                    params_in = body.get("params") if "params" in body else {}
                    desc, params = validate_tool_override(base, desc_in, params_in)
                    cap_store.save_tool_override(key, desc, params)
                    self._json(200, {"ok": True, "tool": effective_tool_entry(base, cap_store.tool_overrides())})
                    return
                if path.startswith("/api/skills/"):
                    parts = [urllib.parse.unquote(x) for x in path[len("/api/skills/"):].split("/")]
                    name = parts[0] if parts else ""
                    if len(parts) == 2 and parts[1] == "meta":
                        body = self._read_json()
                        if not isinstance(body, dict):
                            raise CapabilityError(400, "JSON object body required")
                        res = skill_store.update_meta(name, body)
                        cap_store.record_audit("skill", name, "meta", ",".join(sorted(body.keys())))
                        self._json(200, res)
                        return
                    if len(parts) >= 3 and parts[1] == "files":
                        rel = "/".join(parts[2:])
                        body = self._read_json()
                        if not isinstance(body, dict):
                            raise CapabilityError(400, "JSON object body required")
                        res = skill_store.write_file(name, rel, body.get("content"))
                        cap_store.record_audit("skill", name, "write_file", rel)
                        self._json(200, res)
                        return
                    self._json(404, {"detail": "not found"})
                    return
                self._json(404, {"detail": "not found"})
            except CapabilityError as exc:
                self._json(exc.status, {"detail": exc.detail})
            except json.JSONDecodeError:
                self._json(400, {"detail": "invalid JSON body"})
            except ValueError as exc:
                self._json(400, {"detail": str(exc)})

        def do_PATCH(self):
            if not self._require_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._guard_mutation():
                return
            if path.startswith("/api/") and not self._gate_api(path):
                return
            try:
                if path.startswith("/api/projects/"):
                    parts = path.strip("/").split("/")
                    if len(parts) == 3:
                        p = manager.registry.update_project(parts[2], _prepare_project_body(self._read_json(), manager))
                        if p is None:
                            self._json(404, {"detail": "project not found"})
                        else:
                            self._json(200, {"project": p, "ok": True})
                        return
                self._json(404, {"detail": "not found"})
            except GitSourceError as exc:
                self._json(exc.status, {"detail": exc.message})
            except ValueError as exc:
                self._json(400, {"detail": str(exc)})

        def do_DELETE(self):
            if not self._require_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._guard_mutation():
                return
            if path.startswith("/api/") and not self._gate_api(path):
                return
            if path.startswith("/api/skills/"):
                parts = [urllib.parse.unquote(x) for x in path[len("/api/skills/"):].split("/")]
                name = parts[0] if parts else ""
                try:
                    if len(parts) == 1:
                        res = skill_store.delete_skill(name)
                        cap_store.record_audit("skill", name, "delete", "")
                        self._json(200, res)
                    elif len(parts) >= 3 and parts[1] == "files":
                        rel = "/".join(parts[2:])
                        res = skill_store.delete_file(name, rel)
                        cap_store.record_audit("skill", name, "delete_file", rel)
                        self._json(200, res)
                    else:
                        self._json(404, {"detail": "not found"})
                except CapabilityError as exc:
                    self._json(exc.status, {"detail": exc.detail})
                return
            if path.startswith("/api/runs/") and "/reviews/" in path:
                from .reviews import HumanReviewStore, ReviewError
                parts = path.strip("/").split("/")
                if len(parts) == 5 and parts[3] == "reviews":
                    try:
                        res = HumanReviewStore(manager.runs_root).delete(parts[2], urllib.parse.unquote(parts[4]))
                        self._json(200, res)
                    except ReviewError as exc:
                        self._json(exc.status, {"detail": exc.detail})
                    return
            if path.startswith("/api/runs/"):
                parts = path.strip("/").split("/")
                if len(parts) == 3:
                    try:
                        res = manager.delete_run(parts[2])
                        self._json(200, res)
                    except ValueError as exc:
                        self._json(400, {"detail": str(exc)})
                    return
            if path.startswith("/api/projects/"):
                parts = path.strip("/").split("/")
                if len(parts) == 3:
                    ok = manager.registry.delete_project(parts[2])
                    self._json(200 if ok else 404, {"ok": ok})
                    return
            self._json(404, {"detail": "not found"})

    return Handler


def create_server(
    host: str = "127.0.0.1", port: int = 8790,
    runs_root: str | Path | None = None, default_target: str | Path | None = None,
    auth_enabled: bool | None = None, skills_root: str | Path | None = None,
    allowed_hosts: tuple[str, ...] | list[str] | None = None,
    allow_insecure_bind: bool = False,
    plugins_root: str | Path | None = None, mcp_config: str | Path | None = None,
    backend_factory=None,
) -> ThreadingHTTPServer:
    here = Path(__file__).resolve().parent.parent
    target = default_target or os.getcwd()
    root = runs_root or str(here / ".runs")
    if auth_enabled is None:
        auth_enabled = str(os.environ.get("AGENTLOOP_AUTH", "")).strip().lower() in ("1", "true", "yes", "on")
    _env_insecure = str(os.environ.get("AGENTLOOP_ALLOW_INSECURE_BIND", "")).strip().lower() in ("1", "true", "yes", "on")
    if host not in ("127.0.0.1", "localhost", "::1") and not auth_enabled and not allow_insecure_bind and not _env_insecure:
        raise ValueError(
            f"refusing to bind non-loopback host {host!r} without auth; enable auth (--auth / AGENTLOOP_AUTH=1) "
            "or explicitly pass --allow-insecure-bind"
        )
    manager = RunManager(root, target, skills_root=skills_root, plugins_root=plugins_root, mcp_config=mcp_config, backend_factory=backend_factory)
    auth = AuthManager(root, enabled=bool(auth_enabled))
    cap_store = CapabilityStore(root)
    skill_store = SkillStore(Path(skills_root) if skills_root else here / "skills")
    if auth.enabled and not auth.initialized:
        print(
            f"[agentloop] auth enabled; first-run setup token: {auth.setup_token()} "
            f"(stored at {auth.setup_token_path})",
            file=sys.stderr, flush=True,
        )
    httpd = ThreadingHTTPServer((host, port), make_handler(
        manager, auth=auth, cap_store=cap_store, skill_store=skill_store, allowed_hosts=allowed_hosts,
        plugins_root=plugins_root, mcp_config=mcp_config,
    ))
    httpd.daemon_threads = True
    httpd.manager = manager  # type: ignore[attr-defined]
    httpd.auth = auth  # type: ignore[attr-defined]
    httpd.capabilities = cap_store  # type: ignore[attr-defined]
    httpd.skills = skill_store  # type: ignore[attr-defined]
    return httpd
