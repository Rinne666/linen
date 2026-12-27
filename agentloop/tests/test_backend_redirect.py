"""SEC2 regression: model backends must never follow HTTP redirects with credentials.

Python's default urllib opener re-sends Authorization / x-api-key headers to a
redirect target. A redirecting or compromised gateway would thereby receive the
API key. The backends must refuse 3xx and leave the credential behind.
"""
from __future__ import annotations

import http.server
import json
import threading
import unittest

from agentloop.backends import AnthropicBackend, BackendError, OpenAIBackend


class RedirectLeakTests(unittest.TestCase):
    def setUp(self):
        self.target_hits: list[dict] = []
        test = self

        class Target(http.server.BaseHTTPRequestHandler):
            def _record(self):
                body_len = int(self.headers.get("Content-Length") or 0)
                if body_len:
                    self.rfile.read(body_len)
                test.target_hits.append({
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "x_api_key": self.headers.get("x-api-key"),
                })
                out = json.dumps({
                    "choices": [{"message": {"content": "SHOULD-NOT-REACH"}}],
                    "content": [{"type": "text", "text": "SHOULD-NOT-REACH"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_POST(self):
                self._record()

            def do_GET(self):
                self._record()

            def log_message(self, *args):
                pass

        self.target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
        self.target_port = self.target.server_address[1]
        threading.Thread(target=self.target.serve_forever, daemon=True).start()

        class Redirector(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body_len = int(self.headers.get("Content-Length") or 0)
                if body_len:
                    self.rfile.read(body_len)
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{test.target_port}/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.redirector = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
        self.redirector_port = self.redirector.server_address[1]
        threading.Thread(target=self.redirector.serve_forever, daemon=True).start()

    def tearDown(self):
        self.target.shutdown()
        self.target.server_close()
        self.redirector.shutdown()
        self.redirector.server_close()

    def test_openai_backend_refuses_redirect_and_never_leaks_bearer_token(self):
        b = OpenAIBackend(
            base_url=f"http://127.0.0.1:{self.redirector_port}/v1",
            api_key="SECRET-KEY-XYZ", model="m", max_retries=2,
        )
        with self.assertRaises(BackendError) as ctx:
            b.chat([{"role": "user", "content": "hi"}], [], timeout=5)
        self.assertEqual(ctx.exception.kind, "redirect")
        self.assertEqual(ctx.exception.status, 302)
        self.assertEqual(self.target_hits, [])

    def test_anthropic_backend_refuses_redirect_and_never_leaks_api_key(self):
        b = AnthropicBackend(
            base_url=f"http://127.0.0.1:{self.redirector_port}",
            api_key="SECRET-ANTHROPIC-KEY", model="m", max_retries=2,
        )
        with self.assertRaises(BackendError) as ctx:
            b.chat([{"role": "user", "content": "hi"}], [], timeout=5)
        self.assertEqual(ctx.exception.kind, "redirect")
        self.assertEqual(self.target_hits, [])


if __name__ == "__main__":
    unittest.main()
