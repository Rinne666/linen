#!/usr/bin/env python3
"""Build a separate demo runs_root from a copy of existing runs (never touches the source).

What it does on the copy only:
- adds 2-3 named projects and assigns existing runs to them;
- records a few human-review annotations (confirmed_issue / needs_repro / needs_review / false_positive);
- marks one copied run as failed so statuses are not all identical;
- rewrites snapshot_dir to the copied location so frozen-source lookup keeps working;
- leaves report evidence, candidate buckets and runtime_validated untouched (never fabricates runtime proof).

Usage:
  python3 scripts/seed_demo_console.py --source agentloop/.runs --dest demo-runs
  python3 -m agentloop serve --runs-root demo-runs --port 8792
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agentloop"))

from agentloop.graph import GraphStore  # noqa: E402
from agentloop.projects import ProjectRegistry  # noqa: E402
from agentloop.reviews import HumanReviewStore  # noqa: E402


DEMO_PROJECTS = [
    ("支付结算服务 · 安全审计", "审计支付结算接口的鉴权、金额校验与并发扣款逻辑，找出真实可利用的安全漏洞。"),
    ("文档权限服务 · 越权复核", "复核文档读取与租户隔离实现，确认越权访问风险并补全人工复核结论。"),
    ("案例库基线 · 回归扫描", "对案例库基线做一次回归扫描，作为后续修复对照的基线。"),
]


def _db_rows(dest: Path) -> list[dict]:
    rows = []
    for db in sorted(dest.glob("*/graph.sqlite3")):
        con = sqlite3.connect(str(db))
        con.row_factory = sqlite3.Row
        try:
            row = con.execute(
                "SELECT run_id, goal, target_dir, backend, model, status, created_at FROM runs ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            if row:
                rows.append(dict(row))
        finally:
            con.close()
    rows.sort(key=lambda r: float(r.get("created_at") or 0), reverse=True)
    return rows


def _update_run_status(db_path: Path, run_id: str, status: str, stop_reason: str | None) -> None:
    now = time.time()
    con = sqlite3.connect(str(db_path))
    try:
        row = con.execute("SELECT report_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
        rep = None
        if row and row[0]:
            try:
                rep = json.loads(row[0])
            except Exception:
                rep = None
        if isinstance(rep, dict):
            rep["status"] = status
            rep["stop_reason"] = stop_reason
        con.execute(
            "UPDATE runs SET status=?, stop_reason=?, updated_at=?, finished_at=?, report_json=? WHERE run_id=?",
            (status, stop_reason, now, now, json.dumps(rep, ensure_ascii=False) if rep is not None else None, run_id),
        )
        con.commit()
    finally:
        con.close()
    rj = db_path.parent / "report.json"
    if isinstance(rep, dict) and rj.is_file():
        rj.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")


def _fix_paths(dest: Path) -> None:
    for db in sorted(dest.glob("*/graph.sqlite3")):
        run_id = db.parent.name
        con = sqlite3.connect(str(db))
        try:
            con.execute("UPDATE runs SET snapshot_dir=? WHERE run_id=?", (str(db.parent / "snapshot"), run_id))
            con.commit()
        finally:
            con.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", default=str(ROOT / "agentloop" / ".runs"), help="existing runs_root to copy (read-only)")
    ap.add_argument("--dest", default=str(ROOT / "demo-runs"), help="new directory for the demo runs_root")
    args = ap.parse_args()
    src = Path(args.source).expanduser().resolve()
    dest = Path(args.dest).expanduser().resolve()
    if not (src / "projects.json").parent.is_dir() or not any(src.glob("*/graph.sqlite3")):
        print(f"source has no runs: {src}", file=sys.stderr)
        return 2
    if dest.exists():
        print(f"dest already exists, refusing to overwrite: {dest}", file=sys.stderr)
        return 2
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("_trash"))
    _fix_paths(dest)

    runs = _db_rows(dest)
    if not runs:
        print("no runs found after copy", file=sys.stderr)
        return 2
    default_target = runs[0].get("target_dir") or str(ROOT / "agentloop" / "examples" / "sample_target")
    if not Path(default_target).is_dir():
        default_target = str(ROOT / "agentloop" / "examples" / "sample_target")
    reg = ProjectRegistry(dest, default_target, runs[0].get("goal") or "安全审计")
    existing = {p["title"]: p["id"] for p in reg.list_projects([], lambda rid: {"confirmed": 0}) if not p.get("virtual")}
    pids = []
    for title, goal in DEMO_PROJECTS:
        if title in existing:
            pids.append(existing[title])
        else:
            proj = reg.create_project({"title": title, "target_dir": default_target, "goal": goal})
            pids.append(proj["id"])
    # Distribute runs: newest two -> payment, next -> document, rest -> baseline.
    buckets = [pids[0], pids[0], pids[1]] + [pids[2]] * max(0, len(runs) - 3)
    for i, r in enumerate(runs):
        reg.assign_run(r["run_id"], buckets[min(i, len(buckets) - 1)])

    # Record human reviews on a few findings (demo annotations, stored separately from reports).
    review = HumanReviewStore(dest)
    picks = []
    for r in runs:
        st = GraphStore(dest / r["run_id"] / "graph.sqlite3")
        try:
            run = st.get_run(r["run_id"]) or {}
        finally:
            st.close()
        rep = run.get("report") if isinstance(run.get("report"), dict) else {}
        findings = rep.get("findings") or {}
        confirmed = (findings.get("confirmed") or [])
        unverified = (findings.get("unverified_candidates") or [])
        if confirmed:
            picks.append((r["run_id"], confirmed[0]["fact_id"], "confirmed_issue",
                          "演示数据：人工复核确认问题，建议安排修复并补充回归用例。"))
        elif unverified:
            picks.append((r["run_id"], unverified[0]["fact_id"], "needs_repro",
                          "演示数据：需要先复现再决定是否确认。"))
        if len(picks) >= 4:
            break
    # Add one false-positive-style triage sample on an unreviewed unverified item, if available.
    for r in runs:
        st = GraphStore(dest / r["run_id"] / "graph.sqlite3")
        try:
            run = st.get_run(r["run_id"]) or {}
        finally:
            st.close()
        rep = run.get("report") if isinstance(run.get("report"), dict) else {}
        unverified = ((rep.get("findings") or {}).get("unverified_candidates") or [])
        if unverified and not any(p[0] == r["run_id"] and p[1] == unverified[0]["fact_id"] for p in picks):
            picks.append((r["run_id"], unverified[0]["fact_id"], "needs_review",
                          "演示数据：待人工复核，先保留观察。"))
            break
    applied = []
    for rid, fid, verdict, note in picks[:5]:
        try:
            entry = review.put(rid, fid, verdict, note)
            applied.append((rid, fid, entry["verdict"]))
        except Exception as exc:  # pragma: no cover - demo helper
            print(f"skip review {rid}/{fid}: {exc}")

    # Mark the oldest run as a failed baseline run (demo only; evidence stays intact).
    failed_id = runs[-1]["run_id"]
    _update_run_status(dest / failed_id / "graph.sqlite3", failed_id, "failed", "demo_simulated_failure")

    (dest / "DEMO_DATA_NOTICE.txt").write_text(
        "This directory is a demo copy generated by scripts/seed_demo_console.py.\n"
        f"Source: {src}\n"
        f"Projects added: {', '.join(t for t, _ in DEMO_PROJECTS)}\n"
        f"Human review annotations added: {len(applied)}\n"
        f"Run marked failed for demo: {failed_id}\n"
        "Evidence, candidate buckets and runtime_validated are unchanged; no runtime proof was fabricated.\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "dest": str(dest), "projects": pids, "runs": len(runs),
        "reviews_added": len(applied), "failed_run": failed_id,
        "serve": f"python3 -m agentloop serve --runs-root {dest} --port 8792",
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
