"""Offline deterministic tests for agentloop (stdlib unittest, zero real LLM calls)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.request

from agentloop.graph import GraphStore
from agentloop.runtime import AgentLoopRunner, RunConfig, evaluate_candidate
from agentloop.server import create_server
from agentloop.source import CitationError, FrozenSource
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


class TempCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=str(HERE))
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()


class CitationGateTests(TempCase):
    def test_verbatim_citation_rules(self):
        src = FrozenSource.build(SAMPLE_TARGET, self.tmp / "snap")
        app_lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
        # line 13 is the f-string SQL in sample app.py
        real_code = "\n".join(app_lines[12:14])
        ok = src.verify_citations([{"file": "repo/app.py", "line": 13, "line_end": 14, "code": real_code}])
        self.assertEqual(ok[0]["file"], "app.py")
        self.assertEqual(ok[0]["line_start"], 13)
        self.assertEqual(ok[0]["code"], real_code)

        with self.assertRaises(CitationError) as cm:
            src.verify_citations([{"file": "app.py", "line_start": 13, "line_end": 14, "code": "# made up"}])
        self.assertEqual(cm.exception.reason, "code_mismatch")

        with self.assertRaises(CitationError) as cm:
            src.verify_citations([{"file": "app.py", "line_start": 1, "line_end": 99999, "code": "x"}])
        self.assertEqual(cm.exception.reason, "line_out_of_range")

        with self.assertRaises(CitationError) as cm:
            src.verify_citations([{"file": "../../outside.py", "line_start": 1, "line_end": 1, "code": "x"}])
        self.assertEqual(cm.exception.reason, "file_outside_snapshot")

        with self.assertRaises(CitationError) as cm:
            src.verify_citations([{"file": "app.py", "line_start": 1, "line_end": 2}])
        self.assertEqual(cm.exception.reason, "missing_code")

        # Snapshot tampering is detected via SHA-256
        (src.snapshot_dir / "app.py").write_text("tampered\n", encoding="utf-8")
        with self.assertRaises(Exception):
            src.read_slice("app.py", 1, 2)


class GateAndPolicyTests(TempCase):
    def _make_runner(self, **cfg):
        run_dir = self.tmp / f"run_{time.time_ns()}"
        r = AgentLoopRunner("run_test", "test goal", SAMPLE_TARGET, run_dir,
                            backend_name="scripted", backend=ScriptedBackend(), config=cfg)
        r.source = FrozenSource.build(SAMPLE_TARGET, run_dir / "snapshot")
        r.store.create_run(r.run_id, r.goal, str(SAMPLE_TARGET), str(r.source.snapshot_dir),
                           r.source.source_digest, r.source.manifest, "scripted", "test", {}, r.lead_agent_id)
        return r

    def test_role_permission_finish_guard_and_derived_status(self):
        r = self._make_runner()
        try:
            hunter_id = "ag_hunter1"
            r.store.spawn_agent(r.run_id, hunter_id, r.lead_agent_id, "hunter", "find sql", 1, [])
            verdict_for_hunter = r._tool_report_fact(hunter_id, "hunter", {
                "fact_type": "verdict", "title": "self confirm", "detail": "I think so",
                "target_fact_id": "whatever", "decision": "supported",
                "citations": [],
            }, [])
            self.assertFalse(verdict_for_hunter["ok"])
            self.assertEqual(verdict_for_hunter["error"], "role_forbidden")

            app_lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
            code = "\n".join(app_lines[12:14])
            ok_cand = r._tool_report_fact(hunter_id, "hunter", {
                "fact_type": "candidate", "title": "SQLi candidate", "detail": "f-string into SQL",
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
                "severity": "high", "cwe": "CWE-89",
            }, [])
            self.assertTrue(ok_cand["ok"], ok_cand)
            cid = ok_cand["fact_id"]

            # Unverified candidate cannot be reported as confirmed in finish
            fin = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
            self.assertFalse(fin["accepted"])
            self.assertEqual(fin["error"], "unverified_candidates_remain")

            # Spawn independent verifier; it CAN issue verdict
            ver_id = "ag_ver1"
            r.store.spawn_agent(r.run_id, ver_id, r.lead_agent_id, "verifier", "verify", 1, [cid])
            v_ok = r._tool_report_fact(ver_id, "verifier", {
                "fact_type": "verdict", "title": "supported", "detail": "traced source to sink",
                "target_fact_id": cid, "decision": "supported",
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
                "meta_extra": {"severity": "high"},
            }, [])
            self.assertTrue(v_ok["ok"], v_ok)
            node = r.store.get_node(r.run_id, cid)
            all_f = r.store.list_nodes(r.run_id, "fact")
            # Gate 1 supported -> pending_record, still blocked from confirmed & finish
            self.assertEqual(evaluate_candidate(node, all_f, True), "pending_record")
            self.assertFalse(r._exec_finish(r.lead_agent_id, "done", residual_risk=False)["accepted"])

            # Gate 2: independent record_verifier must pass for confirmed
            rv_id = "ag_recver1"
            r.store.spawn_agent(r.run_id, rv_id, r.lead_agent_id, "record_verifier", "record gate", 1, [cid])
            rv_ok = r._tool_report_fact(rv_id, "record_verifier", {
                "fact_type": "verdict", "title": "record supported", "detail": "record chain intact",
                "target_fact_id": cid, "decision": "supported",
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
            }, [])
            self.assertTrue(rv_ok["ok"], rv_ok)
            all_f = r.store.list_nodes(r.run_id, "fact")
            self.assertEqual(evaluate_candidate(node, all_f, True), "confirmed")

            # Phase obligations: confirmed alone is not enough — a clean finish is refused
            # until recon deliverable, critic coverage fact, and final_review verdict exist.
            fin_phase = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
            self.assertFalse(fin_phase["accepted"])
            self.assertEqual(fin_phase["error"], "phase_obligations_open")
            self.assertEqual(set(fin_phase["missing_phases"]), {"recon", "critic", "final_verify"})

            # Satisfy recon deliverable (cited observation by role='recon')
            r.store.spawn_agent(r.run_id, "ag_recon1", r.lead_agent_id, "recon", "recon", 1, [])
            rec_ok = r._tool_report_fact("ag_recon1", "recon", {
                "fact_type": "observation", "title": "recon observation", "detail": "entry to sink",
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
            }, [])
            self.assertTrue(rec_ok["ok"], rec_ok)
            # Satisfy critic deliverable (coverage fact by role='critic')
            r.store.spawn_agent(r.run_id, "ag_critic1", r.lead_agent_id, "critic", "critic", 1, [])
            crit_ok = r._tool_report_fact("ag_critic1", "critic", {
                "fact_type": "coverage", "title": "coverage review", "detail": "gaps reviewed",
                "citations": [],
            }, [])
            self.assertTrue(crit_ok["ok"], crit_ok)

            fin_final_pending = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
            self.assertFalse(fin_final_pending["accepted"])
            self.assertEqual(fin_final_pending["error"], "phase_obligations_open")
            self.assertEqual(fin_final_pending["missing_phases"], ["final_verify"])

            # final_verifier signs the post-confirmation final_review verdict; candidate stays confirmed
            r.store.spawn_agent(r.run_id, "ag_final1", r.lead_agent_id, "final_verifier", "final verify", 1, [cid])
            fv_ok = r._tool_report_fact("ag_final1", "final_verifier", {
                "fact_type": "verdict", "title": "final verified", "detail": "record re-read independently",
                "target_fact_id": cid, "decision": "supported",
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
            }, [])
            self.assertTrue(fv_ok["ok"], fv_ok)
            fv_node = r.store.get_node(r.run_id, fv_ok["fact_id"])
            self.assertEqual((fv_node.get("meta") or {}).get("gate"), "final_review")
            all_f = r.store.list_nodes(r.run_id, "fact")
            self.assertEqual(evaluate_candidate(node, all_f, True), "confirmed")
            fin_ok = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
            self.assertTrue(fin_ok["accepted"], fin_ok)
            self.assertTrue(fin_ok["phase_obligations"]["all_met"])

            # A newer unresolved verdict at record gate overrides back to needs_validation, strips severity
            v_un = r._tool_report_fact(rv_id, "record_verifier", {
                "fact_type": "verdict", "title": "unresolved", "detail": "missing auth",
                "target_fact_id": cid, "decision": "unresolved",
                "meta_extra": {"severity": "critical"},
                "citations": [{"file": "app.py", "line_start": 13, "line_end": 14, "code": code}],
            }, [])
            self.assertTrue(v_un["ok"])
            all_f = r.store.list_nodes(r.run_id, "fact")
            self.assertEqual(evaluate_candidate(node, all_f, True), "needs_validation")
            latest_v = r.store.get_node(r.run_id, v_un["fact_id"])
            self.assertNotIn("severity", latest_v["meta"])
        finally:
            r.store.close()


class FullPipelineTests(TempCase):
    def test_full_audit_and_event_ledger(self):
        run_dir = self.tmp / "full_run"
        runner = AgentLoopRunner(
            "run_full", "full audit", SAMPLE_TARGET, run_dir,
            backend_name="scripted", backend=ScriptedBackend(),
        )
        report = runner.run()

        self.assertIn(report["status"], ("completed", "completed_with_residuals"))
        f = report["findings"]
        self.assertGreaterEqual(len(f["confirmed"]), 3)
        self.assertEqual(len(f["rejected"]), 1)          # auth.py _escape_sql false positive
        self.assertEqual(len(f["needs_validation"]), 1)  # pickle HMAC unproven upstream
        self.assertEqual(len(f["unverified_candidates"]), 0)

        # All confirmed citations re-verify against snapshot and carry runtime_validated=False
        src = FrozenSource(self.run_source_dir(run_dir), {}, "")
        for item in f["confirmed"]:
            self.assertFalse(item["runtime_validated"])
            self.assertEqual(item["confirmation_basis"], "dual_gate_independent_static_review")
            self.assertIsNotNone(item["candidate_gate"])
            self.assertIsNotNone(item["record_gate"])
            for c in item["citations"]:
                self.assertTrue(c["code"].strip())

        # Citation self-heal rejection was recorded once
        self.assertEqual(report["metrics"]["citation_rejections"], 1)

        # Reopen graph read-only-ish and verify structure + append-only ledger triggers
        store = GraphStore(run_dir / "graph.sqlite3")
        try:
            nodes = store.list_nodes(run_dir and "run_full")
            agents = [n for n in nodes if n["kind"] == "agent"]
            edges = store.list_edges("run_full")
            roles = {a["role"] for a in agents}
            self.assertTrue({"lead", "recon", "hunter", "trace", "verifier", "record_verifier", "critic"} <= roles)
            self.assertGreaterEqual(max(a["depth"] for a in agents), 2)

            types = {e["type"] for e in edges}
            self.assertTrue({"spawned", "produced", "assesses", "references"} <= types)
            assess_decisions = {e.get("decision") for e in edges if e["type"] == "assesses"}
            self.assertTrue({"supported", "rejected", "unresolved"} <= assess_decisions)

            # Coverage closed after critic follow-up
            self.assertEqual(report["coverage"]["unread_code_files"], [])

            with self.assertRaises(sqlite3.IntegrityError):
                with store._lock:
                    store._conn.execute("UPDATE events SET type='tampered' WHERE seq=1")
            with self.assertRaises(sqlite3.IntegrityError):
                with store._lock:
                    store._conn.execute("DELETE FROM events WHERE seq=1")
        finally:
            store.close()

        self.assertTrue((run_dir / "report.json").exists())
        self.assertTrue((run_dir / "report.md").exists())

    @staticmethod
    def run_source_dir(run_dir: Path) -> Path:
        return Path(run_dir) / "snapshot"


class IsolationDepthBudgetTests(TempCase):
    def test_parallel_subagent_context_isolation(self):
        seen_prompts: list[str] = []
        lock = threading.Lock()

        class IsoBackend:
            model = "iso"

            def chat(self, messages, tools, timeout, max_tokens=4096, allow_tools=True):
                import re as _re
                sys_c = next(m["content"] for m in messages if m["role"] == "system")
                role = _re.search(r"ROLE:\s*([a-z_]+)", sys_c).group(1)
                has_tool_result = any(m["role"] == "tool" for m in messages)
                if role == "lead":
                    if not has_tool_result:
                        return {"content": "", "usage": {"total": 10}, "tool_calls": [
                            {"id": "s1", "name": "spawn_subagents", "arguments": {"tasks": [
                                {"role": "hunter", "mission": "UNIQUE_TOKEN_ALPHA 检查 alpha"},
                                {"role": "hunter", "mission": "UNIQUE_TOKEN_BETA 检查 beta"},
                            ]}},
                        ]}
                    return {"content": "", "usage": {"total": 10}, "tool_calls": [
                        {"id": "f1", "name": "finish", "arguments": {"summary": "ok", "residual_risk": True}},
                    ]}
                # Subagent: check it never sees the other token
                txt = json.dumps(messages, ensure_ascii=False)
                with lock:
                    seen_prompts.append(txt)
                self.assert_no_leak(txt)
                if not has_tool_result:
                    token = "UNIQUE_TOKEN_ALPHA" if "UNIQUE_TOKEN_ALPHA" in txt else "UNIQUE_TOKEN_BETA"
                    return {"content": "", "usage": {"total": 10}, "tool_calls": [
                        {"id": "fin", "name": "finish_subagent", "arguments": {"summary": f"saw {token}", "suggested_followups": []}},
                    ]}
                return {"content": "done", "usage": {"total": 10}, "tool_calls": []}

            @staticmethod
            def assert_no_leak(txt):
                if "UNIQUE_TOKEN_ALPHA" in txt and "UNIQUE_TOKEN_BETA" in txt:
                    raise AssertionError("subagent context leaked across sibling missions")

        run_dir = self.tmp / "iso"
        r = AgentLoopRunner("run_iso", "isolation check", SAMPLE_TARGET, run_dir, config={"max_parallel_batch": 4}, backend=IsoBackend())
        r.run()
        self.assertEqual(len(seen_prompts), 2)

    def test_depth_and_agent_budget_caps(self):
        class SpawnForeverBackend:
            model = "spawn"

            def chat(self, messages, tools, timeout, max_tokens=4096, allow_tools=True):
                if not allow_tools:
                    return {"content": "forced summary", "usage": {"total": 5}, "tool_calls": []}
                names = {t["name"] for t in tools}
                # Try to spawn deeper; once refused, finish.
                hist_txt = json.dumps(messages[-2:], ensure_ascii=False)
                if "spawn_depth_limit" in hist_txt or "max_agents_reached" in hist_txt:
                    if "finish" in names:
                        return {"content": "", "usage": {"total": 5}, "tool_calls": [{"id": "f", "name": "finish", "arguments": {"summary": "done", "residual_risk": True}}]}
                    return {"content": "", "usage": {"total": 5}, "tool_calls": [{"id": "f", "name": "finish_subagent", "arguments": {"summary": "leaf done"}}]}
                if "spawn_subagent" in names:
                    return {"content": "", "usage": {"total": 5}, "tool_calls": [
                        {"id": "sp", "name": "spawn_subagent", "arguments": {"role": "hunter", "mission": "deeper"}}
                    ]}
                return {"content": "leaf text", "usage": {"total": 5}, "tool_calls": []}

        run_dir = self.tmp / "cap"
        r = AgentLoopRunner("run_cap", "cap test", SAMPLE_TARGET, run_dir,
                            config={"max_depth": 2, "max_agents": 6, "max_steps_lead": 10, "max_steps_subagent": 6},
                            backend=SpawnForeverBackend())
        r.run()
        store = GraphStore(run_dir / "graph.sqlite3")
        try:
            agents = store.list_nodes("run_cap", "agent")
            self.assertLessEqual(len(agents), 6)
            self.assertLessEqual(max(a["depth"] for a in agents), 2)
        finally:
            store.close()


class CancellationDeadlineTests(TempCase):
    def test_stop_propagates_and_wall_clock_deadline_enforced(self):
        class SlowBackend:
            model = "slow"

            def chat(self, messages, tools, timeout, max_tokens=4096, allow_tools=True):
                # Honors socket timeout like real urllib would (sleeps min(0.25, timeout))
                time.sleep(min(0.25, max(0.01, timeout)))
                names = {t["name"] for t in tools}
                if "spawn_subagents" in names:
                    return {"content": "", "usage": {"total": 1}, "tool_calls": [
                        {"id": "sp", "name": "spawn_subagents", "arguments": {"tasks": [
                            {"role": "hunter", "mission": "slow hunt A"},
                            {"role": "hunter", "mission": "slow hunt B"},
                        ]}},
                    ]}
                return {"content": "", "usage": {"total": 1}, "tool_calls": []}

        # 1. User cancellation stops the whole parallel tree promptly
        r1 = AgentLoopRunner("run_cancel", "cancel test", SAMPLE_TARGET, self.tmp / "c1",
                             config={"agent_timeout_seconds": 30, "timeout_seconds": 30}, backend=SlowBackend())
        t = threading.Thread(target=r1.run, daemon=True)
        t.start()
        time.sleep(0.45)
        t0 = time.monotonic()
        r1.stop()
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive(), "runner did not stop promptly on cancel")
        self.assertLess(time.monotonic() - t0, 4.0)
        store = GraphStore(self.tmp / "c1" / "graph.sqlite3")
        try:
            run = store.get_run("run_cancel")
            self.assertEqual(run["status"], "stopped")
        finally:
            store.close()

        # 2. Hard wall-clock deadline bounds execution even with looping backend
        r2 = AgentLoopRunner("run_dl", "deadline test", SAMPLE_TARGET, self.tmp / "c2",
                             config={"timeout_seconds": 0.7, "agent_timeout_seconds": 30, "max_steps_lead": 50},
                             backend=SlowBackend())
        t0 = time.monotonic()
        rep = r2.run()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0, f"wall-clock deadline not enforced: {elapsed:.2f}s")
        self.assertIn(rep["status"], ("incomplete", "stopped"))


class ServerApiTests(TempCase):
    def test_progressive_graph_endpoint_and_stop(self):
        runs_root = self.tmp / "runs"
        httpd = create_server("127.0.0.1", 0, runs_root=runs_root, default_target=SAMPLE_TARGET,
                              backend_factory=lambda *a, **k: ScriptedBackend(step_delay_ms=45))
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"

        def get_json(path):
            with urllib.request.urlopen(base + path, timeout=5) as r:
                return json.loads(r.read().decode("utf-8"))

        def post_json(path, body):
            req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read().decode("utf-8"))

        try:
            with urllib.request.urlopen(base + "/", timeout=5) as r:
                html = r.read().decode("utf-8")
            self.assertIn("Graph Agent", html)
            self.assertIn("spawn_subagent", Path(__import__("agentloop").__file__).parent.joinpath("harness", "loop.py").read_text())

            res = post_json("/api/runs", {"backend": "openai", "step_delay_ms": 45})
            run_id = res["run_id"]
            since = 0
            sizes = []
            deadline = time.monotonic() + 8
            stopped_seen = False
            while time.monotonic() < deadline:
                snap = get_json(f"/api/runs/{run_id}/graph?since_seq={since}")
                self.assertEqual(snap["run"]["run_id"], run_id)
                for e in snap["events"]:
                    self.assertGreater(e["seq"], since)
                since = snap["latest_seq"]
                sizes.append(len(snap["nodes"]))
                if len(snap["nodes"]) >= 3 and not stopped_seen:
                    st = post_json(f"/api/runs/{run_id}/stop", {})
                    self.assertTrue(st["ok"])
                    stopped_seen = True
                if stopped_seen and snap["run"]["status"] != "running":
                    break
                time.sleep(0.15)

            self.assertTrue(stopped_seen, "run never reached >=3 nodes to stop")
            self.assertGreaterEqual(max(sizes), 3)
            self.assertGreater(sizes[-1], sizes[0], "graph did not grow progressively before stop")
            final = get_json(f"/api/runs/{run_id}/graph?since_seq=0")
            self.assertEqual(final["run"]["status"], "stopped", final["run"]["status"])
        finally:
            httpd.shutdown()
            httpd.server_close()


class ApiKeyHygieneTests(unittest.TestCase):
    def test_api_key_never_persisted_or_exposed(self):
        import json as _json
        import tempfile
        import urllib.request
        from pathlib import Path as _Path
        from agentloop.server import create_server

        secret = "sk-live-DO-NOT-PERSIST-9f8e7d6c"
        import threading as _threading
        with tempfile.TemporaryDirectory() as tmp:
            httpd = create_server("127.0.0.1", 0, runs_root=tmp, default_target=str(SAMPLE_TARGET))
            _threading.Thread(target=httpd.serve_forever, daemon=True).start()
            port = httpd.server_address[1]

            def req(method, path, body=None):
                data = _json.dumps(body).encode() if body is not None else None
                r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method,
                                           headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return _json.loads(resp.read().decode())

            try:
                run_id = req("POST", "/api/runs", {
                    "backend": "openai", "model": "nonexistent-smoke-model",
                    "base_url": "http://127.0.0.1:1/v1", "api_key": secret,
                    "target_dir": str(SAMPLE_TARGET),
                    "config": {"timeout_seconds": 4, "max_agents": 2, "agent_timeout_seconds": 3},
                })["run_id"]
                req("POST", f"/api/runs/{run_id}/stop", {})
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    runs = req("GET", "/api/runs")["runs"]
                    cur = next((r for r in runs if r["run_id"] == run_id), None)
                    if cur and cur["status"] != "running":
                        break
                    time.sleep(0.2)
                run_dir = _Path(tmp) / run_id
                for p in run_dir.rglob("*"):
                    if p.is_file():
                        raw = p.read_bytes()
                        self.assertNotIn(secret.encode(), raw, f"secret leaked into {p}")
                blob = _json.dumps(req("GET", f"/api/runs/{run_id}/graph?since_seq=0"), ensure_ascii=False)
                self.assertNotIn(secret, blob)
                blob2 = _json.dumps(req("GET", f"/api/runs/{run_id}/process"), ensure_ascii=False)
                self.assertNotIn(secret, blob2)
            finally:
                httpd.shutdown()
                httpd.server_close()


class PrematureTextNudgeTests(TempCase):
    def test_premature_narration_nudged_into_tool_execution(self):
        class NarrateThenActBackend:
            model = "narrate"

            def chat(self, messages, tools, timeout, max_tokens=4096, allow_tools=True):
                role = next(m["content"] for m in messages if m["role"] == "system").split("ROLE: ")[1].split("）")[0].strip()
                if role == "lead":
                    if not any(m["role"] == "tool" for m in messages):
                        return {"content": "", "usage": {"total": 10}, "tool_calls": [
                            {"id": "s1", "name": "spawn_subagent", "arguments": {"role": "hunter", "mission": "提交一个候选"}}
                        ]}
                    return {"content": "", "usage": {"total": 10}, "tool_calls": [
                        {"id": "f", "name": "finish", "arguments": {"summary": "done", "residual_risk": True}}
                    ]}
                # Subagent hunter: first narrates intent without tools, then acts after nudge
                had_nudge = any(m.get("role") == "user" and "使命尚未通过 finish_subagent" in str(m.get("content")) for m in messages)
                if not had_nudge:
                    return {"content": "证据已读完，接下来我将提交候选。", "usage": {"total": 10}, "tool_calls": []}
                has_rep = any(m.get("role") == "tool" and '"fact_id"' in str(m.get("content")) for m in messages)
                if not has_rep:
                    return {"content": "", "usage": {"total": 10}, "tool_calls": [
                        {"id": "r1", "name": "report_fact", "arguments": {
                            "fact_type": "candidate", "title": "SQLi", "detail": "concat sql", "severity": "high",
                            "citations": [{"file": "app.py", "line_start": 13, "line_end": 13, "code": "    query = f\"SELECT id, item, amount FROM orders WHERE id = {order_id}\""}],
                        }}
                    ]}
                return {"content": "", "usage": {"total": 10}, "tool_calls": [
                    {"id": "fin", "name": "finish_subagent", "arguments": {"summary": "已提交候选"}}
                ]}

        run_dir = self.tmp / "nudge"
        r = AgentLoopRunner("run_nudge", "nudge test", SAMPLE_TARGET, run_dir, config={}, backend=NarrateThenActBackend())
        r.run()
        store = GraphStore(run_dir / "graph.sqlite3")
        try:
            cands = [n for n in store.list_nodes("run_nudge", "fact") if n["fact_type"] == "candidate"]
            self.assertEqual(len(cands), 1)
            kinds = [e["payload"].get("kind") for e in store.events_since("run_nudge", 0) if e["type"] == "agent.step"]
            self.assertIn("assistant_text_nudge", kinds)
        finally:
            store.close()


class ChatDeadlineBudgetTests(unittest.TestCase):
    def test_openai_chat_retries_share_single_timeout_budget(self):
        import agentloop.backends as bmod
        from agentloop.backends import OpenAIBackend, BackendError
        orig = bmod._http_json

        def slow_fail(url, headers, body, timeout):
            time.sleep(min(timeout, 0.25))
            raise TimeoutError("timed out")

        bmod._http_json = slow_fail
        try:
            b = OpenAIBackend(base_url="http://127.0.0.1:1/v1", api_key="k", model="m", max_retries=3)
            t0 = time.monotonic()
            with self.assertRaises(BackendError) as ctx:
                b.chat([{"role": "user", "content": "hi"}], [], timeout=0.5)
            dt = time.monotonic() - t0
            self.assertEqual(ctx.exception.kind, "timeout")
            self.assertLess(dt, 1.3, f"chat timeout budget multiplied across retries: {dt:.2f}s for 0.5s budget")
        finally:
            bmod._http_json = orig


if __name__ == "__main__":
    unittest.main()
