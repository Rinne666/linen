"""Offline tests for the console shell assets, workbench deep-links and the forward event pager."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
STATIC = HERE.parent / "agentloop" / "static"
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


class ConsoleAssetTests(unittest.TestCase):
    def _get(self, base, path):
        with urllib.request.urlopen(base + path, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")

    def _get_no_redirect(self, base, path):
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            resp = opener.open(base + path, timeout=5)
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")

    def test_merged_console_assets_and_workbench_redirects(self):
        with tempfile.TemporaryDirectory(dir=str(HERE)) as tmp:
            httpd = create_server("127.0.0.1", 0, runs_root=tmp, default_target=SAMPLE_TARGET)
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            try:
                s, shell = self._get(base, "/")
                self.assertEqual(s, 200)
                for needle in ("id=\"mainNav\"", "id=\"sidebar\"",
                               "/static/app.js", "/static/audit-radial.js",
                               "/static/views/radial.js", "/static/views/workbench.js",
                               "/static/views/tools.js",
                               "/static/views/skills.js", "/static/views/extensions.js",
                               "href=\"#/settings/tools\"", "href=\"#/settings/skills\"",
                               "href=\"#/graph\"", "/static/views/run.js", "href=\"#/workbench\"",
                               "data-nav=\"overview\"", "data-nav=\"findings\"",
                               "data-nav=\"workbench\"", "data-nav=\"graph\""):
                    self.assertIn(needle, shell, needle)
                # The global search box is gone from the top bar (in-page filters only).
                self.assertNotIn("globalSearch", shell)
                self.assertNotIn("top-search", shell)
                for p in ("/static/shell.css", "/static/app.js", "/static/ui.js", "/static/audit-radial.js",
                          "/static/views/auth.js", "/static/views/overview.js",
                          "/static/views/radial.js", "/static/views/workbench.js",
                          "/static/views/run.js", "/static/views/findings.js",
                          "/static/views/settings.js", "/static/views/tools.js",
                          "/static/views/skills.js", "/static/views/extensions.js"):
                    s, body = self._get(base, p)
                    self.assertEqual(s, 200, p)
                    self.assertGreater(len(body), 50, p)
                s, ext_js = self._get(base, "/static/views/extensions.js")
                self.assertEqual(s, 200)
                self.assertIn('A.register("extensions"', ext_js)
                self.assertIn("/api/extensions", ext_js)
                s, app_js = self._get(base, "/static/app.js")
                self.assertIn('view: "extensions"', app_js)
                self.assertIn('resolved.view === "extensions"', app_js)
                # Redesign markers: shared UI vocabulary, conclusion-first views, structured logs, stage timeline.
                s, ui_js = self._get(base, "/static/ui.js")
                self.assertIn("window.AgentloopUI", ui_js)
                self.assertIn("pipelineStage", ui_js)
                # Phase obligations / final verification frontend sync.
                _, ui_body = self._get(base, "/static/ui.js")
                self.assertIn("final_verifier", ui_body)
                self.assertIn("final_review", ui_body)
                _, run_body = self._get(base, "/static/views/run.js")
                self.assertIn("阶段义务", run_body)
                self.assertIn("require_phase_obligations", run_body)
                _, findings_body = self._get(base, "/static/views/findings.js")
                self.assertIn("终验门", findings_body)
                self.assertIn("final_verification", findings_body)
                _, settings_body = self._get(base, "/static/views/settings.js")
                self.assertIn("final_verifier", settings_body)
                _, audit_body = self._get(base, "/static/audit-radial.js")
                self.assertIn("phase_recon", audit_body)
                self.assertIn("final_verification", audit_body)
                for path, marker in (("/static/views/findings.js", "可信度流水线"),
                                     ("/static/views/findings.js", "findings-project-rail"),
                                     ("/static/views/run.js", "阶段时间线"),
                                     ("/static/views/run.js", "事件日志"),
                                     ("/static/views/compare.js", "两次结果无差异"),
                                     ("/static/views/workbench.js", "三步发起第一次审计"),
                                     ("/static/views/workbench.js", "查看过程图谱 →"),
                                     ("/static/views/radial.js", "A.register(\"graph\""),
                                     ("/static/views/radial.js", "阶段时间线"),
                                     ("/static/views/radial.js", "已精读"),
                                     ("/static/views/overview.js", "未分组运行"),
                                     ("/static/views/overview.js", "候选"),
                                     ("/static/views/settings.js", "敏感配置"),
                                     ("/static/shell.css", "sticky-actions"),
                                     ("/static/shell.css", "select-card")):
                    _, body = self._get(base, path)
                    self.assertIn(marker, body, path + " missing " + marker)
                # The workbench no longer renders a graph tab of its own.
                _, wb_body = self._get(base, "/static/views/workbench.js")
                self.assertNotIn("过程时间线 / 图谱", wb_body)
                _, graph_body = self._get(base, "/static/views/radial.js")
                self.assertIn('A.register("graph"', graph_body)
                # The graph page must not depend on a newly added static route:
                # a server started before the change would 404 it and leave #/graph blank.
                self.assertNotIn("/static/views/graph.js", shell)
                # Workbench merged into the console: legacy URLs redirect to in-console routes.
                code, headers, _ = self._get_no_redirect(base, "/workbench")
                self.assertEqual(code, 302)
                self.assertEqual(headers.get("Location"), "/#/workbench")
                code, headers, _ = self._get_no_redirect(base, "/workbench?run=run_abc")
                self.assertEqual(code, 302)
                self.assertEqual(headers.get("Location"), "/#/graph?run=run_abc")
                code, headers, _ = self._get_no_redirect(base, "/workbench?project=proj_x&embed=1")
                self.assertEqual(code, 302)
                self.assertEqual(headers.get("Location"), "/#/graph?project=proj_x")
                code, headers, _ = self._get_no_redirect(base, "/workbench.html")
                self.assertEqual(code, 302)
                self.assertEqual(headers.get("Location"), "/#/workbench")
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_console_js_syntax(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node binary required for JS syntax checks")
        files = [STATIC / "app.js", STATIC / "audit-radial.js"] + sorted((STATIC / "views").glob("*.js"))
        for f in files:
            proc = subprocess.run([node, "--check", str(f)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"{f.name}: {proc.stderr}")


class EventPagerTests(unittest.TestCase):
    def _call(self, base, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(base + path, data=data, headers=headers, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_forward_paging_and_validation(self):
        with tempfile.TemporaryDirectory(dir=str(HERE)) as tmp:
            httpd = create_server("127.0.0.1", 0, runs_root=tmp, default_target=SAMPLE_TARGET,
                                  backend_factory=lambda *a, **k: ScriptedBackend())
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            try:
                code, raw = self._call(base, "/api/runs", {"backend": "openai"})
                self.assertEqual(code, 201)
                run_id = json.loads(raw)["run_id"]
                deadline = time.monotonic() + 25
                status_val = "running"
                while time.monotonic() < deadline:
                    code, raw = self._call(base, f"/api/runs/{run_id}/process")
                    status_val = json.loads(raw)["auditProcess"]["run_status"]
                    if status_val not in ("in_progress", "running"):
                        break
                    time.sleep(0.15)
                self.assertIn(status_val, ("completed", "completed_with_residuals"))

                code, raw = self._call(base, f"/api/runs/{run_id}/events?since_seq=0&limit=5")
                self.assertEqual(code, 200)
                page = json.loads(raw)
                self.assertEqual(len(page["events"]), 5)
                self.assertTrue(page["has_more"])
                self.assertGreater(page["latest_seq"], 0)

                seen = []
                since = 0
                for _ in range(80):
                    code, raw = self._call(base, f"/api/runs/{run_id}/events?since_seq={since}&limit=7")
                    self.assertEqual(code, 200)
                    pg = json.loads(raw)
                    seen.extend(pg["events"])
                    if not pg["has_more"] or not pg["events"]:
                        break
                    since = pg["events"][-1]["seq"]
                seqs = [e["seq"] for e in seen]
                self.assertEqual(seqs, sorted(seqs))
                self.assertEqual(len(seqs), len(set(seqs)), "paged events must not duplicate")
                self.assertGreater(len(seqs), 20)
                self.assertTrue(all(e["type"] for e in seen))

                self.assertEqual(self._call(base, f"/api/runs/{run_id}/events?since_seq=nope")[0], 400)
                self.assertEqual(self._call(base, "/api/runs/run_missing/events")[0], 404)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
