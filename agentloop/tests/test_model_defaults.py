from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

from agentloop.backends import OpenAIBackend, build_backend
from agentloop.server import create_server

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"

_CLEAN_ENV = {k: v for k, v in os.environ.items() if k not in (
    "OPENAI_MODEL", "HARNESS_MODEL", "OPENAI_BASE_URL", "HARNESS_BASE_URL", "OPENAI_API_KEY", "HARNESS_API_KEY",
)}


class OpenAIDefaultsTests(unittest.TestCase):
    def test_defaults_are_kimi_k32_flash_via_local_magpie(self):
        with mock.patch.dict(os.environ, _CLEAN_ENV, clear=True):
            b = OpenAIBackend()
            self.assertEqual(b.model, "kimi/k3.2-flash")
            self.assertEqual(b.base_url, "http://127.0.0.1:3425/v1")
            self.assertEqual(b.api_key, "magpie")
            b2 = build_backend("openai")
            self.assertEqual(b2.model, "kimi/k3.2-flash")

    def test_env_and_explicit_overrides_win(self):
        env = dict(_CLEAN_ENV, OPENAI_MODEL="other/model", OPENAI_BASE_URL="http://localhost:8888/v1", OPENAI_API_KEY="env-secret")
        with mock.patch.dict(os.environ, env, clear=True):
            b = OpenAIBackend()
            self.assertEqual(b.model, "other/model")
            self.assertEqual(b.base_url, "http://localhost:8888/v1")
            self.assertEqual(b.api_key, "env-secret")

            b2 = OpenAIBackend(model="explicit/model", base_url="http://127.0.0.1:7777/v1", api_key="explicit-key")
            self.assertEqual(b2.model, "explicit/model")
            self.assertEqual(b2.base_url, "http://127.0.0.1:7777/v1")
            self.assertEqual(b2.api_key, "explicit-key")

    def test_external_base_url_never_gets_magpie_fallback_key(self):
        with mock.patch.dict(os.environ, _CLEAN_ENV, clear=True):
            b = OpenAIBackend(base_url="https://api.openai.com/v1")
            self.assertEqual(b.api_key, "")
            self.assertEqual(b.model, "kimi/k3.2-flash")


class ConfigApiDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        with mock.patch.dict(os.environ, _CLEAN_ENV, clear=True):
            self.httpd = create_server("127.0.0.1", 0, runs_root=str(self.tmp), default_target=str(SAMPLE_TARGET))
            threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
            self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_obj.cleanup()

    def test_config_and_project_key_hygiene(self):
        with mock.patch.dict(os.environ, _CLEAN_ENV, clear=True):
            with urllib.request.urlopen(self.base + "/api/config", timeout=10) as r:
                cfg = json.loads(r.read().decode("utf-8"))
            self.assertEqual(cfg["default_openai_model"], "kimi/k3.2-flash")
            self.assertEqual(cfg["openai_base_url"], "http://127.0.0.1:3425/v1")
            self.assertFalse(cfg["openai_env_key_present"])
            self.assertTrue(any(p["model"] == "kimi/k3.2-flash" for p in cfg["model_presets"]))

            body = {
                "title": "默认模型验证项目", "target_dir": str(SAMPLE_TARGET),
                "backend": "openai", "model": "kimi/k3.2-flash", "base_url": "http://127.0.0.1:3425/v1",
                "api_key": "magpie",
            }
            req = urllib.request.Request(
                self.base + "/api/projects", data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                proj = json.loads(r.read().decode("utf-8"))["project"]
            self.assertEqual(proj["model"], "kimi/k3.2-flash")
            self.assertNotIn("api_key", proj)
            raw = (self.tmp / "projects.json").read_bytes()
            self.assertNotIn(b"api_key", raw)
            self.assertNotIn(b"magpie", raw, "api key value must never appear in projects.json")


if __name__ == "__main__":
    unittest.main()
