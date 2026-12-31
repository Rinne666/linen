"""P1 batch 7: LH2 checkpoint/resume, SEC9 supply-chain/CI guards, SEC10 capability surface, BM3/7/8 metrics."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request

from agentloop.capabilities import CapabilityStore, SkillStore
from agentloop.graph import GraphStore
from agentloop.evaluation import diff_summary, evaluate_report
from agentloop.runtime import AgentLoopRunner
from agentloop.secret_scan import scan
from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _cite(start: int = 13, end: int = 14) -> dict:
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": start, "line_end": end, "code": "\n".join(lines[start - 1:end])}


def _tc(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "name": name, "arguments": arguments}


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def make_runner(self, run_id: str, target: Path = SAMPLE_TARGET, backend=None, **cfg):
        cfg.setdefault("require_phase_obligations", False)
        r = AgentLoopRunner(
            run_id, "resume ops test", target, self.tmp / run_id,
            backend_name="scripted", backend=backend or ScriptedBackend(),
            config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        self.addCleanup(r.close_memory)
        return r


class CheckpointResumeTests(_Case):
    def test_crash_then_resume_continues_from_checkpoint_and_marks_interrupted(self):
        class CrashBackend:
            model = "crash"

            def __init__(self):
                self.calls = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                if self.calls == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                            "tool_calls": [_tc("r1", "read_code_slice",
                                               {"file": "app.py", "start_line": 1, "end_line": 5})]}
                raise KeyboardInterrupt("simulated process kill")

        r = self.make_runner("run_resume", backend=CrashBackend())
        r.store.spawn_agent(r.run_id, "ag_lost", r.lead_agent_id, "hunter", "lost hunter", 1, [])
        with self.assertRaises(KeyboardInterrupt):
            r._run_agent_loop(r.lead_agent_id, "lead", "resume goal", 0, None, [], True)

        events_before = r.store.events_since(r.run_id)
        cps = [e["payload"] for e in events_before if e["type"] == "agent.checkpoint"]
        self.assertEqual(len(cps), 1)
        sha = cps[0]["artifact_sha"]
        self.assertTrue((self.tmp / "run_resume" / "artifacts" / sha).is_file())
        self.assertEqual(r.store.list_nodes(r.run_id, "fact")[0]["fact_type"], "source_snapshot")
        max_seq_before = max(e["seq"] for e in events_before)
        r.store.close()  # simulate process death; ledger stays on disk

        class ResumeBackend:
            model = "resume"

            def __init__(self):
                self.seen = None

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.seen = messages
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "resumed done"})]}

        rb = ResumeBackend()
        r2 = AgentLoopRunner.resume_run("run_resume", runs_root=self.tmp, backend=rb)
        self.addCleanup(r2.store.close)
        self.addCleanup(r2.close_memory)
        report = r2.resume()
        self.assertEqual(report["status"], "completed")
        # Reconstructed transcript includes the pre-crash tool result + assistant pair.
        self.assertIsNotNone(rb.seen)
        roles = [m.get("role") for m in rb.seen]
        self.assertIn("tool", roles)
        self.assertTrue(any(m.get("tool_calls") for m in rb.seen if m.get("role") == "assistant"))
        # Same system prompt & nonce reused from checkpoint (prefix cache / frame consistency).
        sys_msg = next(m["content"] for m in rb.seen if m.get("role") == "system")
        self.assertIn("工具结果数据包络", sys_msg)

        probe = GraphStore(self.tmp / "run_resume" / "graph.sqlite3")
        self.addCleanup(probe.close)
        events_after = probe.events_since("run_resume")
        seqs = [e["seq"] for e in events_after]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(seqs), len(set(seqs)))
        self.assertGreater(max(seqs), max_seq_before)
        self.assertEqual(sum(1 for e in events_after if e["type"] == "run.created"), 1)
        self.assertEqual(sum(1 for e in events_after if e["type"] == "run.finished"), 1)
        source_facts = [f for f in probe.list_nodes("run_resume", "fact")
                        if f["fact_type"] == "source_snapshot"]
        self.assertEqual(len(source_facts), 1)
        lost = probe.get_node("run_resume", "ag_lost")
        self.assertEqual(lost["state"], "interrupted")
        self.assertEqual(lost["error"], "process_interrupted")
        self.assertTrue(any(e["type"] == "agent.interrupted" for e in events_after))
        tool_turns = [e for e in events_after if e["type"] == "agent.step"
                      and e["payload"].get("kind") == "tool_turn"]
        self.assertEqual(len(tool_turns), 2)

    def test_resume_without_checkpoint_fails_cleanly(self):
        class NoopBackend:
            model = "noop"

            def chat(self, *a, **k):
                return {"content": "x", "finish_reason": "stop", "usage": {"total": 1}, "tool_calls": []}

        r = self.make_runner("run_nocp", backend=NoopBackend())
        r.store.close()
        r2 = AgentLoopRunner.resume_run("run_nocp", runs_root=self.tmp, backend=NoopBackend())
        self.addCleanup(r2.store.close)
        self.addCleanup(r2.close_memory)
        with self.assertRaises(ValueError):
            r2.resume()


class SupplyChainAndCapabilityTests(_Case):
    def test_secret_scan_detects_and_ignores_test_markers(self):
        root = self.tmp / "scan"
        root.mkdir()
        (root / "bad.py").write_text('token = "sk-' + "A" * 30 + '"\n', encoding="utf-8")
        (root / "ok.py").write_text('token = "sk-FAKE-' + "B" * 30 + '"\n', encoding="utf-8")
        findings = scan(root)
        self.assertEqual([(f["file"], f["rule"]) for f in findings], [("bad.py", "openai_key")])

    def test_ci_and_dockerfile_pin_and_scan(self):
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for action in ("actions/checkout@", "actions/setup-python@", "actions/setup-node@"):
            line = next(l for l in ci.splitlines() if action in l)
            self.assertNotRegex(line, r"@v\d", f"action not SHA-pinned: {line}")
        self.assertIn("secret_scan.py", ci)
        self.assertIn("compileall", ci)
        dockerfile = (REPO / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}")
        self.assertIn("--allow-insecure-bind", dockerfile)

    def test_skill_xss_payload_stays_data_and_console_csp(self):
        root = self.tmp
        store = SkillStore(root / "skills")
        payload = '<img src=x onerror="alert(1)">'
        res = store.create_skill("xss-check", f"desc {payload}", "MIT", "py", [], "# Body\n" + payload + "\n")
        self.assertEqual(res["name"], "xss-check")
        listed = store.list_skills()[0]
        self.assertIn(payload, listed["description"])  # stored as plain data
        skills_js = (HERE.parent / "agentloop" / "static" / "views" / "skills.js").read_text(encoding="utf-8")
        tools_js = (HERE.parent / "agentloop" / "static" / "views" / "tools.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", skills_js)
        self.assertNotIn("innerHTML", tools_js)
        # mcps frontmatter stays display-only data
        self.assertEqual(listed["mcps"], [])
        cap = CapabilityStore(root)
        cat = {t["key"]: t for t in __import__("agentloop.capabilities", fromlist=["build_tool_catalog"]).build_tool_catalog()}
        self.assertTrue(cat["query_memory"]["roles"])
        self.assertNotIn("hunter", cat["query_memory"]["roles"])
        self.assertNotIn("hunter", cat["retire_memory"]["roles"])

        srv = create_server(port=0, runs_root=root, default_target=SAMPLE_TARGET,
                            auth_enabled=False, skills_root=root / "skills")
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                csp = resp.headers.get("Content-Security-Policy") or ""
            self.assertIn("default-src 'self'", csp)
            self.assertIn("script-src 'self'", csp)
            self.assertIn("object-src 'none'", csp)
        finally:
            srv.shutdown()
            srv.server_close()


class BenchmarkMetricsTests(unittest.TestCase):
    def test_cost_estimate_and_benchmark_diff(self):
        truth = {
            "expected": ["p1"], "negative_controls": [],
            "labels": [{"id": "p1", "vulnerable": True, "category": "sqli", "cwe": "CWE-89", "line_ranges": [
                {"file": "app.py", "line_start": 13, "line_end": 14}]}],
        }
        report = {
            "run_id": "r1", "status": "completed",
            "findings": {"confirmed": [{"fact_id": "f1", "citations": [_cite()], "status": "confirmed"}],
                         "needs_validation": [], "unverified_candidates": [], "rejected": [], "needs_tiebreak": []},
            "metrics": {"tokens": {"prompt": 1_000_000, "completion": 500_000, "total": 1_500_000},
                        "wall_time_seconds": 10.0, "prompt_cache_hit_tokens": 400_000,
                        "prompt_cache_hit_rate": 0.4},
        }
        old_env = os.environ.copy()
        try:
            os.environ["AGENTLOOP_PRICE_PROMPT_PER_M"] = "2.0"
            os.environ["AGENTLOOP_PRICE_COMPLETION_PER_M"] = "8.0"
            ev = evaluate_report(report, truth)
        finally:
            os.environ.clear()
            os.environ.update(old_env)
        self.assertEqual(ev["summary"]["tp_cases"], 1)
        self.assertAlmostEqual(ev["summary"]["estimated_cost_usd"], 2.0 + 4.0, places=4)
        self.assertEqual(ev["summary"]["prompt_cache_hit_tokens"], 400_000)

        prev = {"model": "m-old", "totals": {"tp_cases": 3, "positives_total": 5, "fp_cases": 1,
                                              "negatives_total": 5, "duplicate_candidates": 1, "tokens_total": 1000}}
        cur = {"model": "m-new", "totals": {"tp_cases": 5, "positives_total": 5, "fp_cases": 0,
                                             "negatives_total": 5, "duplicate_candidates": 0, "tokens_total": 800}}
        diff = diff_summary(prev, cur)
        self.assertTrue(diff["improved"])
        self.assertFalse(diff["regressed"])
        self.assertEqual(diff["deltas"]["tp_cases"], 2)
        self.assertEqual(diff["deltas"]["fp_cases"], -1)
        worse = diff_summary(cur, prev)
        self.assertTrue(worse["regressed"])
        self.assertFalse(worse["improved"])


if __name__ == "__main__":
    unittest.main()
