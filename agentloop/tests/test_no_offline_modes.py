"""Regression guard: production runtime exposes real model backends only.

The deterministic ScriptedBackend lives exclusively in `tests/scripted_backend.py`
for offline unit tests; it must never be accepted by runtime defaults, the HTTP
API, project registry, or the CLI backend choices.
"""
from __future__ import annotations

from dataclasses import fields
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from agentloop.backends import build_backend
from agentloop.projects import ALLOWED_BACKENDS, ProjectRegistry
from agentloop.runtime import RunConfig
from agentloop.server import create_server


class NoOfflineModesTests(unittest.TestCase):
    def test_backend_factory_and_config_reject_scripted(self):
        with self.assertRaises(ValueError):
            build_backend("scripted")
        names = {f.name for f in fields(RunConfig)}
        self.assertNotIn("scripted_step_delay_ms", names)
        self.assertNotIn("inject_citation_error", names)
        self.assertEqual(ALLOWED_BACKENDS, ("openai", "anthropic"))

    def test_project_default_backend_is_openai(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg = ProjectRegistry(tmp, tmp, "goal")
            proj = reg.create_project({"title": "t", "target_dir": tmp})
            self.assertEqual(proj["backend"], "openai")
            with self.assertRaises(ValueError):
                reg.create_project({"title": "bad", "target_dir": tmp, "backend": "scripted"})

    def test_http_api_rejects_scripted_backend_and_does_not_advertise_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            httpd = create_server("127.0.0.1", 0, runs_root=tmp, default_target=tmp)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            try:
                with urllib.request.urlopen(base + "/api/config", timeout=5) as r:
                    cfg = json.loads(r.read().decode("utf-8"))
                ids = [p.get("id") for p in cfg.get("backends", [])]
                self.assertNotIn("scripted", ids)
                self.assertIn("openai", ids)
                req = urllib.request.Request(
                    base + "/api/runs",
                    data=json.dumps({"backend": "scripted"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(cm.exception.code, 400)
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
