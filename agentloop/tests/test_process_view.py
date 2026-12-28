"""Integration tests: agentloop graph -> radial model (live & replay) + HTTP endpoints."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error

from agentloop.graph import GraphStore
from agentloop.process_view import build_process_payload, build_replay_payload, to_radial_fact
from agentloop.runtime import AgentLoopRunner, evaluate_candidate
from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"
MODULE = HERE.parent / "agentloop" / "static" / "audit-radial.js"


def node_models(calls):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node required")
    script = f"""
const api = require({json.dumps(str(MODULE))});
const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(inp.map(([fn, args]) => api[fn](...args))));
"""
    out = subprocess.run(["node", "-e", script], input=json.dumps(calls), capture_output=True, text=True, check=True, timeout=30)
    return json.loads(out.stdout)


class ProcessProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(dir=str(HERE))
        cls.tmp = Path(cls._tmp.name)
        cls.run_id = "run_radial"
        r = AgentLoopRunner(cls.run_id, "对示例商城做多代理审计", SAMPLE_TARGET, cls.tmp / cls.run_id,
                            backend_name="scripted", backend=ScriptedBackend())
        cls.report = r.run()
        store = GraphStore(cls.tmp / cls.run_id / "graph.sqlite3")
        try:
            cls.proc = build_process_payload(store, cls.run_id)
            cls.replay = build_replay_payload(store, cls.run_id)
        finally:
            store.close()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_live_lights_all_8_stages_two_diamonds_and_three_outcomes(self):
        m = node_models([["buildLiveModel", [self.proc]]])[0]
        by = {n["id"]: n for n in m["nodes"]}
        for sid in ("snapshot", "recon", "coverage", "hunt", "critic", "candidate_review", "record_review", "report"):
            self.assertTrue(by[sid]["visible"], f"stage {sid} not visible: {by[sid]}")
        self.assertEqual(by["candidate_review"]["shape"], "diamond")
        self.assertEqual(by["record_review"]["shape"], "diamond")

        self.assertTrue(by["confirmed"]["visible"])
        self.assertTrue(by["rejected"]["visible"])
        self.assertTrue(by["unresolved"]["visible"])
        self.assertIn("3", by["confirmed"]["sub"])
        self.assertIn("1", by["rejected"]["sub"])
        self.assertIn("1", by["unresolved"]["sub"])

        # Record review owns confirmed edge
        self.assertIn("edge_record_review_confirmed", [e["id"] for e in m["edges"] if e["visible"]])

        # Subagent satellites present across stages (hunter, trace, verifier, record_verifier)
        sats = [n for n in m["nodes"] if n["shape"] == "sat" and n["visible"]]
        sat_stages = {n["satForStage"] for n in sats}
        self.assertTrue({"hunt", "candidate_review", "record_review"} <= sat_stages)
        self.assertTrue(any("trace" in n["title"] or n["title"] == "追踪" for n in sats))

    def test_replay_frames_monotonic_and_never_leak_future_verdicts(self):
        frames = self.replay["frames"]
        self.assertGreaterEqual(len(frames), 8)
        prev_facts = -1
        for fr in frames:
            nf = len(fr["project"]["facts"])
            self.assertGreaterEqual(nf, prev_facts, "facts disappeared between cumulative replay frames")
            prev_facts = nf

        first_ver_idx = next(
            (i for i, fr in enumerate(frames) if any(f["type"] == "finding_verified" for f in fr["project"]["facts"])),
            None,
        )
        self.assertIsNotNone(first_ver_idx, "expected finding_verified frames in completed run")
        self.assertGreater(first_ver_idx, 2)

        calls = [["buildLiveModel", [{"replay": {"active": True, "frames": frames, "frameIndex": i}}]] for i in range(len(frames))]
        models = node_models(calls)
        for i, m in enumerate(models):
            by = {n["id"]: n for n in m["nodes"]}
            if i < first_ver_idx:
                self.assertFalse(by["confirmed"]["visible"], f"confirmed leaked at replay frame {i} before first finding_verified")
        last_by = {n["id"]: n for n in models[-1]["nodes"]}
        self.assertTrue(last_by["confirmed"]["visible"])
        self.assertTrue(last_by["report"]["visible"])

        # Early frame has no report stage yet
        early_by = {n["id"]: n for n in models[1]["nodes"]}
        self.assertFalse(early_by["report"]["visible"])


class RecordGateDropTests(unittest.TestCase):
    def test_record_gate_can_drop_candidate_supported_at_gate_one(self):
        cand = {"id": "c1", "fact_type": "candidate", "title": "疑似注入", "meta": {}}
        t1 = {"id": "v1", "fact_type": "verdict", "seq": 2, "author_role": "verifier", "meta": {"target_fact_id": "c1", "decision": "supported", "gate": "candidate_review"}}
        t2_drop = {"id": "v2", "fact_type": "verdict", "seq": 5, "author_role": "record_verifier", "meta": {"target_fact_id": "c1", "decision": "rejected", "gate": "record_review"}}

        self.assertEqual(evaluate_candidate(cand, [cand, t1], True), "pending_record")
        self.assertEqual(evaluate_candidate(cand, [cand, t1, t2_drop], True), "rejected")
        # Single-gate disabled mode would confirm on t1
        self.assertEqual(evaluate_candidate(cand, [cand, t1], False), "confirmed")

        rf_t1 = to_radial_fact(t1)
        rf_drop = to_radial_fact(t2_drop)
        self.assertEqual(rf_t1["type"], "finding_record")
        self.assertEqual(rf_drop["type"], "finding_dropped")

        # Feed into JS model: only dropped -> rejected visible, confirmed hidden
        stages = [
            {"id": "candidate_review", "title": "c", "state": "recorded", "fact_ids": ["v1"], "intent_ids": [], "counts": {"facts": 1, "tasks": 0, "runs": 0}},
            {"id": "record_review", "title": "r", "state": "recorded", "fact_ids": ["v2"], "intent_ids": [], "counts": {"facts": 1, "tasks": 0, "runs": 0}},
        ]
        m = node_models([["buildLiveModel", [{
            "auditProcess": {"registered": True, "run_status": "completed", "stages": stages, "facts": [rf_t1, rf_drop], "findings": []},
            "project": {"facts": [rf_t1, rf_drop], "intents": []},
        }]]])[0]
        by = {n["id"]: n for n in m["nodes"]}
        self.assertFalse(by["confirmed"]["visible"])
        self.assertTrue(by["rejected"]["visible"])


class HttpLandingTests(unittest.TestCase):
    def test_static_demo_process_replay_endpoints(self):
        with tempfile.TemporaryDirectory(dir=str(HERE)) as tmp:
            httpd = create_server("127.0.0.1", 0, runs_root=tmp, default_target=SAMPLE_TARGET,
                                  backend_factory=lambda *a, **k: ScriptedBackend())
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}"

            def get(path):
                with urllib.request.urlopen(base + path, timeout=5) as r:
                    return r.status, r.read()

            try:
                status, html = get("/")
                text = html.decode("utf-8")
                self.assertEqual(status, 200)
                # Unified console shell hosts overview / workbench (projects + radial graph) / findings / settings.
                self.assertIn('<script src="/static/app.js"></script>', text)
                self.assertIn('<script src="/static/audit-radial.js"></script>', text)
                self.assertIn('id="mainNav"', text)
                self.assertIn("/static/views/findings.js", text)
                self.assertIn("/static/views/workbench.js", text)
                self.assertIn("/static/views/radial.js", text)
                self.assertIn('href="#/workbench"', text)

                # Legacy /workbench redirects into the merged console route (see test_console_assets).
                for static_path in ("/static/shell.css", "/static/app.js", "/static/audit-radial.js",
                                    "/static/views/auth.js", "/static/views/overview.js", "/static/views/run.js",
                                    "/static/views/radial.js", "/static/views/workbench.js",
                                    "/static/views/findings.js", "/static/views/settings.js",
                                    "/static/views/tools.js", "/static/views/skills.js"):
                    s, body = get(static_path)
                    self.assertEqual(s, 200, static_path)
                    self.assertTrue(body)

                s, js = get("/static/audit-radial.js")
                self.assertEqual(s, 200)
                self.assertIn(b"buildLiveModel", js)

                # SIMULATION demo fixtures were removed; old fixture URLs must no longer be served.
                for n in ("a", "b", "c"):
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        get(f"/static/demo/audit-radial-sim-{n}.json")
                    self.assertEqual(cm.exception.code, 404)

                # Whitelist blocks arbitrary static paths
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    get("/static/../README.md")
                self.assertEqual(cm.exception.code, 404)

                req = urllib.request.Request(base + "/api/runs", data=json.dumps({"backend": "openai", "step_delay_ms": 0}).encode(), headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=5) as r:
                    run_id = json.loads(r.read())["run_id"]

                # Immediate /process works right after 201 (synchronous prepare)
                s, body = get(f"/api/runs/{run_id}/process")
                self.assertEqual(s, 200)
                proc = json.loads(body)
                self.assertEqual(len(proc["auditProcess"]["stages"]), 8)
                snap_stage = next(x for x in proc["auditProcess"]["stages"] if x["id"] == "snapshot")
                self.assertEqual(snap_stage["state"], "recorded")

                # Wait for run to complete then fetch replay & report
                deadline = time.monotonic() + 20
                status_val = "running"
                while time.monotonic() < deadline:
                    _, pr = get(f"/api/runs/{run_id}/process")
                    status_val = json.loads(pr)["auditProcess"]["run_status"]
                    if status_val not in ("in_progress", "running"):
                        break
                    time.sleep(0.1)
                self.assertIn(status_val, ("completed", "completed_with_residuals"))

                _, rbody = get(f"/api/runs/{run_id}/replay")
                frames = json.loads(rbody)["frames"]
                self.assertGreater(len(frames), 5)
                _, repbody = get(f"/api/runs/{run_id}/report")
                rep = json.loads(repbody)
                self.assertGreaterEqual(len(rep["findings"]["confirmed"]), 3)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
