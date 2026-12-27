"""SEC4: HTTP surface hardening — Host allowlist, 413 body cap, security headers/CSP, no inline script."""
from __future__ import annotations

import http.client
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

from agentloop.server import MAX_REQUEST_BODY_BYTES, create_server

REPO = Path(__file__).resolve().parents[2]
SAMPLE_TARGET = REPO / "agentloop" / "examples" / "sample_target"


class HttpHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def _server(self, **kwargs):
        httpd = create_server("127.0.0.1", 0, runs_root=str(self.tmp / "runs"),
                              default_target=str(SAMPLE_TARGET), **kwargs)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"

    def test_security_headers_on_json_html_static_and_errors(self):
        httpd, base = self._server()
        for path in ("/api/health", "/", "/static/boot.js", "/api/runs/run_missing/report"):
            try:
                with urllib.request.urlopen(base + path, timeout=5) as r:
                    hdrs = r.headers
                    code = r.status
                    body = r.read()
            except urllib.error.HTTPError as exc:
                hdrs = exc.headers
                code = exc.code
                body = exc.read()
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff", path)
            self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer", path)
            self.assertEqual(hdrs.get("X-Frame-Options"), "DENY", path)
            csp = hdrs.get("Content-Security-Policy") or ""
            self.assertIn("default-src 'self'", csp, path)
            self.assertIn("script-src 'self'", csp, path)
            self.assertIn("frame-ancestors 'none'", csp, path)
            if path == "/":
                self.assertEqual(code, 200)
                html = body.decode("utf-8")
                self.assertNotIn("<script>", html, "inline <script> would violate script-src 'self'")
                self.assertIn('<script src="/static/boot.js"></script>', html)

    def test_oversized_body_is_rejected_413_before_handler(self):
        httpd, base = self._server()
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        try:
            conn.putrequest("POST", "/api/runs")
            conn.putheader("Host", f"127.0.0.1:{httpd.server_address[1]}")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(MAX_REQUEST_BODY_BYTES + 100))
            conn.endheaders()
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            self.assertEqual(resp.status, 413)
            self.assertIn("too large", body)
        finally:
            conn.close()

    def test_invalid_host_header_is_rejected_400(self):
        httpd, _ = self._server()
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        try:
            conn.putrequest("GET", "/api/health", skip_host=True)
            conn.putheader("Host", "evil.example")
            conn.endheaders()
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            self.assertEqual(resp.status, 400)
            self.assertIn("invalid Host header", body)
        finally:
            conn.close()

    def test_allowed_hosts_option_and_env_allow_explicit_hostname(self):
        with mock.patch.dict(os.environ, {"AGENTLOOP_ALLOWED_HOSTS": "cairn.local"}):
            httpd, _ = self._server()
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            try:
                conn.putrequest("GET", "/api/health", skip_host=True)
                conn.putheader("Host", "cairn.local:8790")
                conn.endheaders()
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                resp.read()
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
