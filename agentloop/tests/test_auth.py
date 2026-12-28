"""Offline tests for single-admin auth (ARTEX auth.go mechanisms, stdlib port)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from agentloop.auth import AuthError, AuthManager
from agentloop.server import create_server

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class AuthManagerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _ready(self, password="correct-horse-9"):
        mgr = AuthManager(self.root, enabled=True)
        token = mgr.setup_token()
        self.assertTrue(token)
        mgr.init_password(token, password)
        return mgr

    def test_lifecycle_init_login_logout_change_password(self):
        mgr = AuthManager(self.root, enabled=True)
        st = mgr.status(None)
        self.assertTrue(st["enabled"])
        self.assertFalse(st["initialized"])
        self.assertFalse(st["authenticated"])

        # Key hygiene: 32-byte key, 0600, setup token file 0600
        self.assertEqual(len(mgr.key_path.read_bytes()), 32)
        self.assertEqual(os.stat(mgr.key_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(mgr.setup_token_path).st_mode & 0o777, 0o600)

        with self.assertRaises(AuthError) as cm:
            mgr.init_password("wrong-token", "password-123")
        self.assertEqual(cm.exception.status, 403)
        with self.assertRaises(AuthError) as cm:
            mgr.init_password(mgr.setup_token(), "short")
        self.assertEqual(cm.exception.status, 400)
        mgr.init_password(mgr.setup_token(), "correct-horse-9")
        self.assertTrue(mgr.initialized)
        self.assertFalse(mgr.setup_token_path.exists(), "setup token file is deleted once initialized")
        with self.assertRaises(AuthError) as cm:
            mgr.init_password("anything", "another-pass-1")
        self.assertEqual(cm.exception.status, 409)

        with self.assertRaises(AuthError) as cm:
            mgr.login("wrong-password", ip="10.0.0.1")
        self.assertEqual(cm.exception.status, 401)
        issued = mgr.login("correct-horse-9", ip="10.0.0.1")
        token = issued["token"]
        claims = mgr.verify_token(token)
        self.assertIsNotNone(claims)
        self.assertEqual(claims["sub"], "admin")
        self.assertEqual(claims["pv"], 1)

        # Password hash is never stored in clear.
        raw_db = mgr.db_path.read_bytes()
        self.assertNotIn(b"correct-horse-9", raw_db)

        # Tampered tokens rejected.
        parts = token.split(".")
        bad_sig = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
        self.assertIsNone(mgr.verify_token(bad_sig))
        self.assertIsNone(mgr.verify_token("not-a-jwt"))
        # Flip a middle signature character: the last base64url char only carries padding
        # bits, so flipping it can decode to the identical signature bytes (test flake).
        sig = parts[2]
        mid = len(sig) // 2
        flipped = sig[:mid] + ("A" if sig[mid] != "A" else "B") + sig[mid + 1:]
        self.assertIsNone(mgr.verify_token(f"{parts[0]}.{parts[1]}.{flipped}"))

        mgr.logout(token)
        self.assertIsNone(mgr.verify_token(token))

        token2 = mgr.login("correct-horse-9", ip="10.0.0.1")["token"]
        with self.assertRaises(AuthError) as cm:
            mgr.change_password(token2, "wrong-current", "new-password-9", ip="10.0.0.1")
        self.assertEqual(cm.exception.status, 401)
        new_tok = mgr.change_password(token2, "correct-horse-9", "new-password-9", ip="10.0.0.1")["token"]
        self.assertIsNone(mgr.verify_token(token2), "password change invalidates old sessions")
        self.assertIsNotNone(mgr.verify_token(new_tok))
        with self.assertRaises(AuthError) as cm:
            mgr.login("correct-horse-9", ip="10.0.0.2")
        self.assertEqual(cm.exception.status, 401)
        self.assertIsNotNone(mgr.login("new-password-9", ip="10.0.0.2"))

    def test_login_rate_limit_per_ip(self):
        mgr = self._ready()
        for _ in range(5):
            with self.assertRaises(AuthError) as cm:
                mgr.login("wrong-password", ip="10.9.9.9")
            self.assertEqual(cm.exception.status, 401)
        with self.assertRaises(AuthError) as cm:
            mgr.login("correct-horse-9", ip="10.9.9.9")
        self.assertEqual(cm.exception.status, 429)
        # Other IPs unaffected.
        self.assertIsNotNone(mgr.login("correct-horse-9", ip="10.9.9.10")["token"])

    def test_disabled_manager_is_open(self):
        mgr = AuthManager(self.root, enabled=False)
        self.assertEqual(mgr.status(None)["enabled"], False)
        self.assertTrue(mgr.status(None)["authenticated"])
        self.assertFalse((self.root / "_auth").exists())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AuthHttpTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.runs_root = Path(self._tmp.name)
        self.httpd = create_server("127.0.0.1", 0, runs_root=self.runs_root, default_target=SAMPLE_TARGET, auth_enabled=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def call(self, method, path, body=None, token=None, headers=None, follow=True):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if token:
            hdrs["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
        try:
            resp = opener.open(req, timeout=5)
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def _json(self, raw):
        return json.loads(raw.decode("utf-8")) if raw else {}

    def test_full_auth_http_flow(self):
        # Public endpoints stay open; everything else is closed until login.
        self.assertEqual(self.call("GET", "/api/health")[0], 200)
        code, _, raw = self.call("GET", "/api/auth/status")
        self.assertEqual(code, 200)
        auth = self._json(raw)["auth"]
        self.assertEqual((auth["enabled"], auth["initialized"], auth["authenticated"]), (True, False, False))
        for path in ("/api/runs", "/api/projects", "/api/config", "/api/agents", "/api/tools", "/api/skills"):
            self.assertEqual(self.call("GET", path)[0], 401, path)
        self.assertEqual(self.call("POST", "/api/runs", {"backend": "openai", "api_key": "test"})[0], 401)

        # Shell HTML is reachable for the login UI; workbench redirects once initialized.
        self.assertEqual(self.call("GET", "/")[0], 200)
        setup_token = (self.runs_root / "_auth" / "setup-token.txt").read_text(encoding="utf-8").strip()
        self.assertEqual(self.call("POST", "/api/auth/init", {"token": "bad", "password": "correct-horse-9"})[0], 403)
        code, _, raw = self.call("POST", "/api/auth/init", {"token": setup_token, "password": "correct-horse-9"})
        self.assertEqual(code, 200)
        self.assertEqual(self.call("POST", "/api/auth/init", {"token": setup_token, "password": "correct-horse-9"})[0], 409)

        code, headers, _ = self.call("GET", "/workbench", follow=False)
        self.assertEqual(code, 302)
        self.assertEqual(headers.get("Location"), "/#/login")

        # Wrong password then correct login; cookie attributes + Bearer both work.
        self.assertEqual(self.call("POST", "/api/auth/login", {"password": "nope-nope"})[0], 401)
        code, headers, raw = self.call("POST", "/api/auth/login", {"password": "correct-horse-9"})
        self.assertEqual(code, 200)
        token = self._json(raw)["token"]
        cookie = (headers.get("Set-Cookie") or "").split(";", 1)[0]
        self.assertIn("agentloop_session=", cookie)
        self.assertIn("HttpOnly", headers.get("Set-Cookie", ""))
        self.assertIn("SameSite=Strict", headers.get("Set-Cookie", ""))

        code, _, raw = self.call("GET", "/api/auth/status", token=token)
        self.assertTrue(self._json(raw)["auth"]["authenticated"])
        code, _, raw = self.call("GET", "/api/runs", token=token)
        self.assertEqual(code, 200)
        self.assertIn("runs", self._json(raw))
        code, _, _ = self.call("GET", "/api/projects", headers={"Cookie": cookie})
        self.assertEqual(code, 200)
        code, _, raw = self.call("GET", "/api/agents", token=token)
        self.assertEqual(code, 200)
        agents = self._json(raw)
        self.assertFalse(agents["editable"])
        self.assertIn("lead", [r["role"] for r in agents["roles"]])
        code, headers, _ = self.call("GET", "/workbench", headers={"Cookie": cookie}, follow=False)
        self.assertEqual(code, 302)
        self.assertEqual(headers.get("Location"), "/#/workbench")

        # Private key and auth DB are never served.
        for path in ("/static/../_auth/jwt.key", "/_auth/jwt.key", "/static/../_auth/auth.sqlite3"):
            self.assertEqual(self.call("GET", path)[0], 404, path)

        # Logout revokes the token.
        code, _, _ = self.call("POST", "/api/auth/logout", {}, token=token)
        self.assertEqual(code, 200)
        self.assertEqual(self.call("GET", "/api/runs", token=token)[0], 401)

        # Change password: old token invalid immediately, new token works.
        token = self._json(self.call("POST", "/api/auth/login", {"password": "correct-horse-9"})[2])["token"]
        self.assertEqual(self.call("POST", "/api/auth/change-password", {"current_password": "bad-current", "new_password": "new-password-9"}, token=token)[0], 401)
        code, _, raw = self.call("POST", "/api/auth/change-password", {"current_password": "correct-horse-9", "new_password": "new-password-9"}, token=token)
        self.assertEqual(code, 200)
        new_token = self._json(raw)["token"]
        self.assertEqual(self.call("GET", "/api/runs", token=token)[0], 401)
        self.assertEqual(self.call("GET", "/api/runs", token=new_token)[0], 200)


if __name__ == "__main__":
    unittest.main()
