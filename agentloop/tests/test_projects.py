from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request

from agentloop.projects import ProjectRegistry, RUN_MAP_UNGROUPED
from agentloop.server import create_server

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class ProjectApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = self.tmp_obj.name
        self.httpd = create_server("127.0.0.1", 0, runs_root=self.tmp, default_target=str(SAMPLE_TARGET))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        # Stop any scripted runs started by this test and wait for their worker threads
        # before removing the temporary runs_root (otherwise artifacts can still be written).
        mgr = getattr(self.httpd, "manager", None)
        if mgr is not None:
            for rid in list(getattr(mgr, "_runners", {}).keys()):
                try:
                    mgr.stop_run(rid)
                except Exception:
                    pass
            for th in list(getattr(mgr, "_threads", {}).values()):
                th.join(timeout=10)
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_obj.cleanup()

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_crud_persistence_and_delete_to_ungrouped(self):
        # Unmapped legacy run auto-groups by target_dir on list_projects
        rid0 = self.req("POST", "/api/runs", {"backend": "scripted", "scripted_step_delay_ms": 10, "config": {"scripted_step_delay_ms": 10}})["run_id"]
        projs = self.req("GET", "/api/projects")["projects"]
        self.assertTrue(any(r["run_id"] == rid0 for p in projs for r in p["runs"]), "legacy unmapped run auto-grouped into project")
        auto_pid = next(p["id"] for p in projs if any(r["run_id"] == rid0 for r in p["runs"]))

        # Explicit create + rename/persist
        p = self.req("POST", "/api/projects", {"title": "商城后端仓库", "target_dir": str(SAMPLE_TARGET), "backend": "openai", "model": "m-x", "settings": {"max_depth": 2, "max_parallel_batch": 3}, "api_key": "SHOULD-NOT-SAVE"})["project"]
        self.assertEqual(p["title"], "商城后端仓库")
        self.assertNotIn("api_key", p)

        p2 = self.req("PATCH", f"/api/projects/{p['id']}", {"title": "商城后端（改名）", "status": "archived"})["project"]
        self.assertEqual(p2["title"], "商城后端（改名）")
        self.assertEqual(p2["status"], "archived")

        reg2 = ProjectRegistry(self.tmp, str(SAMPLE_TARGET), "g")
        reloaded = reg2.get(p["id"])
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded["title"], "商城后端（改名）")

        # Runs linked to deleted project go to virtual ungrouped project and never resurrect project
        run_res = self.req("POST", f"/api/projects/{auto_pid}/runs", {"config": {"scripted_step_delay_ms": 10}})
        rid1 = run_res["run_id"]
        self.assertEqual(run_res["project_id"], auto_pid)
        self.req("POST", f"/api/projects/{auto_pid}/delete", {})
        projs_after = self.req("GET", "/api/projects")["projects"]
        self.assertFalse(any(x["id"] == auto_pid for x in projs_after), "deleted project not resurrected")
        ung = next(x for x in projs_after if x["id"] == RUN_MAP_UNGROUPED)
        self.assertTrue(any(r["run_id"] in (rid0, rid1) for r in ung["runs"]), "runs of deleted project preserved in ungrouped")

        # Unified console shell at / (and merged workbench route inside it)
        with urllib.request.urlopen(self.base + "/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
        self.assertIn("Graph Agent", html)
        self.assertIn("mainNav", html)
        self.assertIn('href="#/workbench"', html)
        with urllib.request.urlopen(self.base + "/workbench", timeout=5) as resp:
            merged = resp.read().decode("utf-8")
        self.assertIn("Graph Agent", merged)
        self.assertIn("id=\"mainNav\"", merged)

    def test_project_run_defaults_and_metrics_and_key_hygiene(self):
        secret = "sk-proj-NEVER-WRITE-123456789"
        proj = self.req("POST", "/api/projects", {
            "title": "密钥卫生项目", "target_dir": str(SAMPLE_TARGET),
            "goal": "项目默认使命测试", "backend": "scripted",
            "settings": {"scripted_step_delay_ms": 10, "max_depth": 2},
            "api_key": secret, "base_url": "http://127.0.0.1:1/v1",
        })["project"]
        pid = proj["id"]
        # Start run inheriting goal/backend/settings from project; scripted ignores base_url, finish fast
        # Override base_url to empty string? base_url non-empty on scripted is harmless (ScriptedBackend ignores).
        # Pass payload config override for step delay to be certain.
        res = self.req("POST", f"/api/projects/{pid}/runs", {"config": {"scripted_step_delay_ms": 10}, "api_key": secret})
        rid = res["run_id"]
        self.assertEqual(res["project_id"], pid)

        deadline = time.monotonic() + 20
        cur = None
        while time.monotonic() < deadline:
            runs = self.req("GET", "/api/runs")["runs"]
            cur = next((r for r in runs if r["run_id"] == rid), None)
            if cur and cur["status"] != "running":
                break
            time.sleep(0.2)
        self.assertIsNotNone(cur)
        self.assertNotEqual(cur["status"], "running")
        self.assertEqual(cur["project_id"], pid)
        self.assertEqual(cur["goal"], "项目默认使命测试", "run inherited goal from project")

        p_detail = self.req("GET", f"/api/projects/{pid}")["project"]
        self.assertEqual(p_detail["run_count"], 1)
        self.assertGreaterEqual(p_detail["stats"]["confirmed"], 1, "project stats include confirmed findings from dual gates")
        self.assertGreaterEqual(p_detail["stats"]["coverage_pct"], 50.0)

        for fp in Path(self.tmp).rglob("*"):
            if fp.is_file():
                self.assertNotIn(secret.encode(), fp.read_bytes(), f"secret persisted in {fp}")


if __name__ == "__main__":
    unittest.main()
