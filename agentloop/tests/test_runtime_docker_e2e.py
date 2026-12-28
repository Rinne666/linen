"""Real Docker sandbox differential E2E tests (opt-in: AGENTLOOP_DOCKER_TESTS=1).

Never falls back to host execution. Requires Docker daemon + local python:3.12-slim-bookworm image.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from agentloop.runtime import AgentLoopRunner
from agentloop.sandbox import doctor
from agentloop.sandbox.artifacts import ArtifactStore
from agentloop.report import build_report
from agentloop.sandbox.verify import run_differential_verification
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _fixed_app() -> str:
    text = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8")
    return (
        text.replace('query = f"SELECT id, item, amount FROM orders WHERE id = {order_id}"',
                     'query = "SELECT id, item, amount FROM orders WHERE id = ?"')
        .replace("return execute_raw(query)", "return execute_query(query, (str(order_id),))")
    )


def _poc() -> str:
    return (
        "import sqlite3, sys\n"
        "sys.path.insert(0, '/repo')\n"
        "import app\n"
        "conn = sqlite3.connect('/work/shop.sqlite3')\n"
        "conn.execute('CREATE TABLE orders (id INTEGER, item TEXT, amount REAL)')\n"
        "conn.execute('CREATE TABLE secrets (flag TEXT)')\n"
        "conn.execute(\"INSERT INTO orders VALUES (1, 'book', 10)\")\n"
        "conn.execute(\"INSERT INTO secrets VALUES ('TOP_SECRET_FLAG')\")\n"
        "conn.commit(); conn.close()\n"
        "rows = app.get_order('1 UNION SELECT 99, flag, 0 FROM secrets')\n"
        "if any('TOP_SECRET_FLAG' in str(r) for r in rows):\n"
        "    print('SQLI_REPRODUCED')\n"
        "    sys.exit(0)\n"
        "print('NOT_REPRODUCED')\n"
        "sys.exit(1)\n"
    )


@unittest.skipUnless(os.environ.get("AGENTLOOP_DOCKER_TESTS") == "1", "set AGENTLOOP_DOCKER_TESTS=1 to run real Docker sandbox E2E")
class RealDockerDifferentialTests(unittest.TestCase):
    def setUp(self):
        rep = doctor()
        self.assertTrue(rep["checks"]["daemon"] and rep["checks"]["image_present"] and rep["checks"]["runtime_available"], rep)
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_shipped_example_job_file_via_cli(self):
        import sys
        job = HERE.parent / "examples" / "sandbox_jobs" / "sqli_diff.json"
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "-m", "agentloop", "verify-sandbox", "--job", str(job), "--artifacts-dir", str(self.tmp / "cli-art")],
            cwd=str(HERE.parent), env=env, capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["runtime_validated"])
        self.assertEqual(out["verdict"], "validated")
        self._no_leftover_containers()

    def _no_leftover_containers(self):
        out = subprocess.run(["docker", "ps", "-a", "--filter", "name=agentloop-sbx", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=15)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "", "agentloop sandbox containers were not cleaned up")

    def test_direct_differential_blocks_self_print_and_invalid_patch(self):
        snap = self.tmp / "snap_vuln"
        import shutil
        shutil.copytree(SAMPLE_TARGET, snap)
        candidate = {"id": "f_sqli_demo", "title": "SQLi", "citations": [{"file": "app.py", "line_start": 13, "line_end": 14}]}
        common = dict(
            candidate=candidate, command=["python3", "poc.py"],
            expected_exit_code=0, expected_stdout_contains="SQLI_REPRODUCED",
            snapshot_dir=snap, artifact_dir=self.tmp / "artifacts", timeout_seconds=30,
        )
        # 1) Real reproduction + trace + valid fixed control -> validated
        good = run_differential_verification(
            **common, test_files=[{"path": "poc.py", "content": _poc()}],
            fixed_files=[{"path": "app.py", "content": _fixed_app()}],
        )
        self.assertEqual(good["verdict"], "validated", good["reasons"])
        self.assertTrue(good["runtime_validated"])

        # 2) Marker-only script that never touches target code -> blocked by trace gate
        fake = run_differential_verification(
            **common, test_files=[{"path": "poc.py", "content": "print('SQLI_REPRODUCED')\n"}],
            fixed_files=[{"path": "app.py", "content": _fixed_app()}],
        )
        self.assertEqual(fake["verdict"], "not_reproduced", fake)
        self.assertFalse(fake["runtime_validated"])

        # 3) Non-crashing negative-control requirement: broken raise-at-import patch -> invalid_negative_control
        broken_patch = run_differential_verification(
            **common, test_files=[{"path": "poc.py", "content": _poc()}],
            fixed_files=[{"path": "app.py", "content": "raise RuntimeError('boom')\n"}],
        )
        self.assertEqual(broken_patch["verdict"], "invalid_negative_control", broken_patch)
        self.assertFalse(broken_patch["runtime_validated"])
        self._no_leftover_containers()

    def test_reproducer_role_end_to_end_real_docker_writes_unforgeable_fact(self):
        r = AgentLoopRunner(
            "run_rt_e2e", "runtime verification e2e", SAMPLE_TARGET, self.tmp / "run_rt_e2e",
            backend_name="scripted", backend=ScriptedBackend(), config={},
        )
        report = r.run()
        # Re-open closed store via fresh runner? run() closed store; reopen read-write to add runtime verification
        r.store = r.store.__class__(Path(r.run_dir) / "graph.sqlite3")
        from agentloop.sandbox.verify import extract_trace  # noqa: F401 (module import smoke)
        try:
            cands = [
                f for f in r.store.list_nodes(r.run_id, "fact")
                if f.get("fact_type") == "candidate" and "SQL" in f.get("title", "")
            ]
            self.assertTrue(cands)
            # Find a candidate that passed both static gates
            from agentloop.runtime import evaluate_candidate
            facts = r.store.list_nodes(r.run_id, "fact")
            target = next((c for c in cands if evaluate_candidate(c, facts, True) == "confirmed"), cands[0])
            # Ensure initial review exists so role gate allows verification
            if evaluate_candidate(target, facts, True) == "unverified":
                self.fail("expected scripted pipeline to have reviewed candidate")

            aid = "ag_repro_e2e"
            r.store.spawn_agent(r.run_id, aid, r.lead_agent_id, "reproducer", f"验证候选 {target['id']}", 1, [target["id"]])
            res = r._run_agent_loop(
                aid, "reproducer", f"验证 SQL 注入候选 {target['id']}", 1,
                r.lead_agent_id, [target["id"]], is_root=False,
            )
            self.assertTrue(res["ok"], res)
            rt_facts = [
                f for f in r.store.list_nodes(r.run_id, "fact")
                if f.get("fact_type") == "runtime_verification" and (f.get("meta") or {}).get("target_fact_id") == target["id"]
            ]
            self.assertEqual(len(rt_facts), 1, res)
            self.assertTrue(rt_facts[0]["meta"]["runtime_validated"], rt_facts[0]["detail"])
            rep2 = build_report(r.store, r.run_id, "completed", None, "e2e done")
            all_items = [x for k in ("confirmed", "needs_validation", "unverified_candidates", "rejected") for x in rep2["findings"][k]]
            t_entry = next(x for x in all_items if x["fact_id"] == target["id"])
            self.assertTrue(t_entry["runtime_validated"])
            self.assertEqual(t_entry["runtime_verification"]["verdict"], "validated")
            # Every non-runtime-verified candidate stays runtime_validated=False
            for x in all_items:
                if x["fact_id"] != target["id"]:
                    self.assertFalse(x["runtime_validated"])
            arts = ArtifactStore(Path(r.run_dir) / "artifacts")
            self.assertIsNotNone(arts.get_bytes(t_entry["runtime_verification"]["result_artifact"]))
        finally:
            r.store.close()
        self._no_leftover_containers()


if __name__ == "__main__":
    unittest.main()
