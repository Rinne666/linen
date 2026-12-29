"""Regression tests for console data口径 + P1 audit workflow APIs (no network/model calls)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from agentloop.compare import compare_reports
from agentloop.graph import GraphStore
from agentloop.projects import ProjectRegistry
from agentloop.server import create_server
from agentloop.source import FrozenSource
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _call(base, method, path, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8")
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw or "{}")
        except Exception:
            return exc.code, {"raw": raw}


def _cand(fid, title, cwe, file, ls, le, code, sev="high"):
    return {
        "fact_id": fid, "title": title, "detail": "detail " + title, "status": "unverified", "raw_status": "pending_record",
        "citations": [{"file": file, "line_start": ls, "line_end": le, "code": code}],
        "author_agent_id": "ag1", "severity": sev, "cwe": cwe, "runtime_validated": False,
        "candidate_gate": None, "record_gate": None, "verdict": None,
        "runtime_verification": None,
    }


class AggregationTests(unittest.TestCase):
    def test_project_stats_aggregate_all_runs_and_keep_latest(self):
        with tempfile.TemporaryDirectory() as d:
            reg = ProjectRegistry(d, d, "goal")
            p = reg.create_project({"title": "p", "target_dir": d})
            reg.assign_new_run("r1", {"target_dir": d, "goal": "g", "backend": "openai", "model": ""}, explicit_pid=p["id"])
            reg.assign_new_run("r2", {"target_dir": d, "goal": "g", "backend": "openai", "model": ""}, explicit_pid=p["id"])
            runs = [{"run_id": "r2", "status": "completed", "created_at": 20, "backend": "openai", "model": ""},
                    {"run_id": "r1", "status": "completed", "created_at": 10, "backend": "openai", "model": ""}]
            by = {
                "r1": {"confirmed": 1, "rejected": 0, "unverified": 2, "needs_validation": 0, "candidates": 3, "coverage_pct": 50.0, "agents": 2, "tokens": 100},
                "r2": {"confirmed": 2, "rejected": 1, "unverified": 0, "needs_validation": 1, "candidates": 4, "coverage_pct": 100.0, "agents": 3, "tokens": 250},
            }
            out = reg.list_projects(runs, lambda rid: by[rid])
            proj = next(x for x in out if x["id"] == p["id"])
            self.assertEqual(proj["stats"]["confirmed"], 3)
            self.assertEqual(proj["stats"]["unverified"], 2)
            self.assertEqual(proj["stats"]["tokens"], 350)
            self.assertEqual(proj["stats"]["coverage_pct"], 75.0)
            self.assertEqual(proj["stats"]["agents"], 5)
            self.assertEqual(proj["stats_scope"], "all_runs")
            self.assertEqual(proj["stats_latest"]["confirmed"], 2)
            self.assertEqual(proj["stats_latest_run_id"], "r2")
            self.assertEqual(proj["run_count"], 2)

    def test_project_stats_aggregate_severity_and_review_counts(self):
        with tempfile.TemporaryDirectory() as d:
            reg = ProjectRegistry(d, d, "goal")
            p = reg.create_project({"title": "p", "target_dir": d})
            reg.assign_new_run("r1", {"target_dir": d, "goal": "g", "backend": "openai", "model": ""}, explicit_pid=p["id"])
            reg.assign_new_run("r2", {"target_dir": d, "goal": "g", "backend": "openai", "model": ""}, explicit_pid=p["id"])
            runs = [{"run_id": "r2", "status": "completed", "created_at": 20}, {"run_id": "r1", "status": "completed", "created_at": 10}]
            by = {
                "r1": {"confirmed": 1, "rejected": 0, "unverified": 0, "needs_validation": 0, "candidates": 1,
                       "tokens": 10, "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
                       "runtime_validated": 1, "reviewed": 1, "human_confirmed": 1, "human_false_positive": 0},
                "r2": {"confirmed": 1, "rejected": 0, "unverified": 0, "needs_validation": 0, "candidates": 1,
                       "tokens": 20, "severity_counts": {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0},
                       "runtime_validated": 0, "reviewed": 0, "human_confirmed": 0, "human_false_positive": 0},
            }
            proj = next(x for x in reg.list_projects(runs, lambda rid: by[rid]) if x["id"] == p["id"])
            self.assertEqual(proj["stats"]["severity_counts"]["critical"], 1)
            self.assertEqual(proj["stats"]["severity_counts"]["high"], 2)
            self.assertEqual(proj["stats"]["runtime_validated"], 1)
            self.assertEqual(proj["stats"]["reviewed"], 1)
            self.assertEqual(proj["stats"]["human_confirmed"], 1)


class CompareModuleTests(unittest.TestCase):
    def test_compare_matches_cwe_line_title_and_flags_bucket_changes(self):
        a = {"run_id": "A", "findings": {"confirmed": [
            _cand("f_a1", "SQL injection in query builder", "CWE-89", "app.py", 13, 14, "c1"),
            _cand("f_a2", "SSRF via base_url env key leak", "CWE-918", "server.py", 74, 79, "c2"),
        ]}}
        b = {"run_id": "B", "findings": {"unverified_candidates": [
            _cand("f_b1", "SQL injection query builder input", "CWE-89", "app.py", 13, 13, "c3"),
            _cand("f_b2", "SSRF base_url env key leak", "CWE-918", "server.py", 409, 411, "c4"),
        ]}}
        res = compare_reports(a, b, "A", "B")
        self.assertGreaterEqual(res["summary"]["both"], 2)
        both = [g for g in res["groups"] if g["status"] == "both"]
        self.assertTrue(any(g["match_reason"].startswith("CWE + 引用行重叠") for g in both))
        self.assertTrue(any(g.get("bucket_change") for g in both))
        self.assertGreaterEqual(res["summary"]["bucket_changes"], 2)
        self.assertFalse(res["summary"]["identical"])

    def test_compare_identical_reports_and_severity_change(self):
        rep = {"run_id": "A", "findings": {"confirmed": [_cand("f_1", "SQL injection in query builder", "CWE-89", "app.py", 13, 14, "c", "high")]}}
        same = compare_reports(rep, rep, "A", "B")
        self.assertTrue(same["summary"]["identical"])
        self.assertEqual(same["summary"]["added"], 0)
        self.assertEqual(same["summary"]["removed"], 0)
        self.assertEqual(same["summary"]["severity_changes"], 0)
        bumped = {"run_id": "B", "findings": {"confirmed": [_cand("f_2", "SQL injection in query builder", "CWE-89", "app.py", 13, 14, "c", "critical")]}}
        changed = compare_reports(rep, bumped, "A", "B")
        self.assertFalse(changed["summary"]["identical"])
        self.assertEqual(changed["summary"]["severity_changes"], 1)
        both = [g for g in changed["groups"] if g["status"] == "both"][0]
        self.assertEqual(both["severity_change"], "high → critical")


class ConsoleP1ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.skills_root = self.tmp / "skills"
        sk = self.skills_root / "audit-x"
        sk.mkdir(parents=True)
        (sk / "SKILL.md").write_text('---\nname: audit-x\ndescription: "test skill"\n---\n\n# Test\n', encoding="utf-8")
        self.runs_root = self.tmp / "runs"
        self.run_a = "run_a"
        self.run_b = "run_b"
        self._make_run(self.run_a, "SQL injection in query", "CWE-89", "app.py", 13, 14, "confirmed", 1234, 12.5)
        self._make_run(self.run_b, "SSRF via base_url", "CWE-918", "server.py", 74, 79, "unverified_candidates", 4321, 25.0)
        # skill attribution fixture
        (self.runs_root / self.run_a / "skills_attribution.json").write_text(json.dumps({
            "loaded": [{"name": "audit-x", "source": "project", "description": "test skill"}],
        }), encoding="utf-8")
        st = GraphStore(self.runs_root / self.run_a / "graph.sqlite3")
        try:
            st.record_skill_usage(self.run_a, "ag1", "audit-x", "read", True)
        finally:
            st.close()
        self.httpd = create_server(
            "127.0.0.1", 0, runs_root=self.runs_root, default_target=SAMPLE_TARGET,
            auth_enabled=False, skills_root=self.skills_root,
            backend_factory=lambda *a, **k: ScriptedBackend(),
        )
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_obj.cleanup()

    def _make_run(self, run_id, title, cwe, file, ls, le, bucket, tokens, wall):
        rd = self.runs_root / run_id
        fs = FrozenSource.build(SAMPLE_TARGET, rd / "snapshot")
        st = GraphStore(rd / "graph.sqlite3")
        try:
            st.create_run(run_id, "goal " + run_id, str(SAMPLE_TARGET), str(fs.snapshot_dir), fs.source_digest,
                          fs.manifest, "openai", "kimi/k3.2-flash",
                          {"max_tokens_total": 2000000, "timeout_seconds": 900, "max_agents": 12}, "lead_x")
            lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
            code = "\n".join(lines[ls - 1:min(le, len(lines))]) or "row"
            node, _ = st.add_fact(run_id, "ag1", "candidate", title, "detail", [
                {"file": file, "line_start": ls, "line_end": le, "code": code}
            ], {"severity": "high", "cwe": cwe})
            fid = node["id"]
            cand = _cand(fid, title, cwe, file, ls, le, code)
            findings = {"confirmed": [], "needs_validation": [], "unverified_candidates": [], "rejected": [], "needs_tiebreak": []}
            findings[bucket] = [cand]
            report = {
                "schema_version": "agentloop.report.v1", "run_id": run_id, "status": "completed",
                "stop_reason": None, "goal": "goal", "source_digest": fs.source_digest,
                "backend": "openai", "model": "kimi/k3.2-flash", "harness": {}, "lead_summary": "sum",
                "findings": findings,
                "metrics": {
                    "agents_total": 2, "max_depth": 2, "tokens": {"total": tokens, "prompt": tokens // 2, "completion": tokens // 2},
                    "citation_rejections": 3, "wall_time_seconds": wall,
                    "candidate_counts": {"confirmed": 1 if bucket == "confirmed" else 0, "unverified": 1 if bucket != "confirmed" else 0},
                    "coverage": {"code_files_total": 1, "code_files_read": 1, "coverage_pct": 100.0, "unread_code_files": []},
                },
                "markdown": "# report\n\n## 确认\n\n- **x** (`%s`)\n" % fid,
            }
            st.finish_run(run_id, "completed", None, report)
            self._first_fact = getattr(self, "_first_fact", {})
            self._first_fact[run_id] = fid
        finally:
            st.close()

    def test_cross_run_compare_endpoint_and_report_note(self):
        code, data = _call(self.base, "GET", f"/api/compare?run_a={self.run_a}&run_b={self.run_b}")
        self.assertEqual(code, 200, data)
        self.assertIn("groups", data)
        self.assertEqual(data["summary"]["a_total"], 1)
        self.assertEqual(data["summary"]["b_total"], 1)
        self.assertIn("启发式", data["note"])
        self.assertEqual(_call(self.base, "GET", "/api/compare?run_a=only_one")[0], 400)

    def test_human_reviews_api_isolated_from_graph_and_report(self):
        fid = self._first_fact[self.run_a]
        before = GraphStore(self.runs_root / self.run_a / "graph.sqlite3")
        try:
            ev_before = len(before.events_since(self.run_a, 0))
        finally:
            before.close()
        code, data = _call(self.base, "GET", f"/api/runs/{self.run_a}/reviews")
        self.assertEqual(code, 200)
        self.assertEqual(data["reviews"], {})
        code, res = _call(self.base, "PUT", f"/api/runs/{self.run_a}/reviews/{fid}", {"verdict": "confirmed_issue", "note": "manual ok"})
        self.assertEqual(code, 200, res)
        self.assertEqual(res["review"]["verdict"], "confirmed_issue")
        p = self.runs_root / self.run_a / ".human_reviews.json"
        self.assertTrue(p.is_file())
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        code, data = _call(self.base, "GET", f"/api/runs/{self.run_a}/reviews")
        self.assertEqual(data["counts"]["confirmed_issue"], 1)
        self.assertEqual(_call(self.base, "PUT", f"/api/runs/{self.run_a}/reviews/{fid}", {"verdict": "bad"})[0], 400)
        self.assertEqual(_call(self.base, "PUT", f"/api/runs/{self.run_a}/reviews/f_missing", {"verdict": "false_positive"})[0], 404)
        after = GraphStore(self.runs_root / self.run_a / "graph.sqlite3")
        try:
            self.assertEqual(len(after.events_since(self.run_a, 0)), ev_before)
        finally:
            after.close()
        code, res = _call(self.base, "DELETE", f"/api/runs/{self.run_a}/reviews/{fid}")
        self.assertEqual(code, 200)
        self.assertTrue(res["removed"])
        self.assertEqual(_call(self.base, "GET", f"/api/runs/{self.run_a}/reviews")[1]["reviews"], {})

    def test_run_detail_source_slice_and_skill_usage(self):
        code, data = _call(self.base, "GET", f"/api/runs/{self.run_a}")
        self.assertEqual(code, 200, data)
        run = data["run"]
        self.assertEqual(run["config"]["max_tokens_total"], 2000000)
        self.assertEqual(run["config"]["timeout_seconds"], 900)
        self.assertEqual(run["stop_reason"], None)
        code, src = _call(self.base, "GET", f"/api/runs/{self.run_a}/source?file=app.py&line=13&end=14")
        self.assertEqual(code, 200, src)
        self.assertTrue(src["from_frozen_snapshot"])
        self.assertTrue(src["lines"])
        self.assertTrue(src["absolute_path"].endswith("app.py"))
        code, proc = _call(self.base, "GET", f"/api/runs/{self.run_a}/process")
        self.assertEqual(code, 200)
        self.assertEqual(proc["skills"]["used"][0]["name"], "audit-x")
        self.assertEqual(proc["skills"]["loaded"][0]["name"], "audit-x")
        code, skills = _call(self.base, "GET", "/api/skills")
        sk = next(s for s in skills["skills"] if s["name"] == "audit-x")
        self.assertEqual(sk["calls"], 1)
        self.assertEqual(sk["tasks"], 1)
        self.assertEqual(sk["usage_agents"], ["ag1"])
        self.assertIsNotNone(sk["last_used"])
        # project stats endpoint aggregates every run in the same group consistently
        code, proj = _call(self.base, "GET", "/api/projects")
        group = next(p for p in proj["projects"] if any(r["run_id"] == self.run_a for r in p["runs"]))
        self.assertGreaterEqual(group["run_count"], 2)
        self.assertTrue(any(r["run_id"] == self.run_b for r in group["runs"]))
        self.assertEqual(group["stats_scope"], "all_runs")
        self.assertEqual(group["stats"]["confirmed"] + group["stats"]["unverified"], 2)
        self.assertGreaterEqual(group["stats"]["tokens"], 1234 + 4321 - 5000)  # total across grouped historical runs
        self.assertEqual(group["stats"]["tokens"], 1234 + 4321)
        self.assertEqual(group["stats"]["severity_counts"]["high"], 2)
        self.assertEqual(group["stats"]["runtime_validated"], 0)
        # run list carries severity / review aggregates used by overview and compare cards
        code, runs_res = _call(self.base, "GET", "/api/runs")
        self.assertEqual(code, 200)
        run_row = next(r for r in runs_res["runs"] if r["run_id"] == self.run_a)
        self.assertEqual(run_row["severity_counts"]["high"], 1)
        self.assertEqual(run_row["reviewed"], 0)
        self.assertIn("runtime_validated", run_row)
        self.assertIn("target_dir", run_row)

    def test_rerun_endpoint_clones_config_and_rejects_missing(self):
        code, res = _call(self.base, "POST", f"/api/runs/{self.run_a}/rerun", {})
        self.assertEqual(code, 201, res)
        new_id = res["run_id"]
        self.assertNotEqual(new_id, self.run_a)
        self.assertEqual(res["rerun_of"], self.run_a)
        mgr = self.httpd.manager
        for th in list(getattr(mgr, "_threads", {}).values()):
            th.join(timeout=15)
        code, detail = _call(self.base, "GET", f"/api/runs/{new_id}")
        self.assertEqual(code, 200, detail)
        self.assertEqual(detail["run"]["config"]["max_tokens_total"], 2000000)
        self.assertEqual(detail["run"]["config"]["timeout_seconds"], 900)
        self.assertEqual(_call(self.base, "POST", "/api/runs/run_missing/rerun", {})[0], 400)

    def test_assign_run_then_delete_moves_to_trash(self):
        code, res = _call(self.base, "POST", "/api/projects", {"title": "assigned", "target_dir": str(SAMPLE_TARGET)})
        self.assertEqual(code, 201, res)
        pid = res["project"]["id"]
        code, data = _call(self.base, "POST", f"/api/runs/{self.run_b}/assign", {"project_id": pid})
        self.assertEqual(code, 200, data)
        self.assertEqual(data["project_id"], pid)
        code, p = _call(self.base, "GET", f"/api/projects/{pid}")
        self.assertEqual(code, 200)
        self.assertTrue(any(r["run_id"] == self.run_b for r in p["project"]["runs"]))
        code, d = _call(self.base, "DELETE", f"/api/runs/{self.run_b}")
        self.assertEqual(code, 200, d)
        self.assertIn("_trash", d["moved_to"])
        self.assertEqual(_call(self.base, "GET", f"/api/runs/{self.run_b}")[0], 404)
        self.assertTrue((self.runs_root / d["moved_to"] / "graph.sqlite3").is_file())


if __name__ == "__main__":
    unittest.main()
