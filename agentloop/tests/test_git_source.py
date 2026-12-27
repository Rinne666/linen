from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from agentloop.git_source import GitSourceError, clone_github_repo, validate_github_url
from agentloop.server import create_server

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class GitSourceUnitTests(unittest.TestCase):
    def test_validate_github_url_formats_and_rejections(self):
        self.assertEqual(validate_github_url("https://github.com/owner/repo"), ("https://github.com/owner/repo", "owner", "repo"))
        self.assertEqual(validate_github_url("https://github.com/owner/repo.git/"), ("https://github.com/owner/repo", "owner", "repo"))
        self.assertEqual(validate_github_url("https://www.github.com/owner/repo/"), ("https://github.com/owner/repo", "owner", "repo"))
        self.assertEqual(validate_github_url("git@github.com:owner/repo.git"), ("https://github.com/owner/repo", "owner", "repo"))

        bad = [
            "https://example.com/owner/repo",
            "file:///tmp/repo",
            "https://user:tok123@github.com/owner/repo",
            "https://github.com/onlyowner",
            "https://github.com/a/b/c",
            "https://github.com/../repo",
            "",
        ]
        for u in bad:
            with self.assertRaises(GitSourceError, msg=u):
                validate_github_url(u)

    def test_clone_invokes_git_safely_and_cleans_failure(self):
        seen = {}
        with tempfile.TemporaryDirectory() as tmp:
            def fake_ok(cmd, **kwargs):
                seen["cmd"] = cmd
                seen["env"] = kwargs.get("env") or {}
                dest = Path(cmd[-1])
                dest.mkdir(parents=True)
                (dest / "README.md").write_text("hi")
                return _Proc(0)

            res = clone_github_repo("https://github.com/foo/bar.git", tmp, runner=fake_ok)
            self.assertEqual(res["repo_url"], "https://github.com/foo/bar")
            self.assertEqual(res["owner"], "foo")
            self.assertEqual(res["repo"], "bar")
            self.assertTrue(Path(res["target_dir"]).is_dir())
            self.assertIn(str(Path(tmp).resolve()), res["target_dir"])
            self.assertEqual(seen["env"].get("GIT_TERMINAL_PROMPT"), "0")
            self.assertEqual(seen["cmd"][1:4], ["clone", "--depth", "1"])

            def fake_fail(cmd, **kwargs):
                Path(cmd[-1]).mkdir(parents=True)
                (Path(cmd[-1]) / "partial").write_text("x")
                return _Proc(128, "", "fatal: repository 'https://github.com/foo/nope.git/' not found")

            with self.assertRaises(GitSourceError) as ctx:
                clone_github_repo("https://github.com/foo/nope", tmp, runner=fake_fail)
            self.assertEqual(ctx.exception.status, 400)
            self.assertIn("仓库克隆失败", ctx.exception.message)
            self.assertEqual(len(list(Path(tmp).glob("foo-nope-*"))), 0, "partial clone directory must be removed")

            def fake_timeout(cmd, **kwargs):
                raise subprocess.TimeoutExpired(cmd, 1)

            with self.assertRaises(GitSourceError) as ctx2:
                clone_github_repo("https://github.com/foo/slow", tmp, runner=fake_timeout, timeout=1)
            self.assertEqual(ctx2.exception.status, 504)


class GitHubProjectApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.httpd = create_server("127.0.0.1", 0, runs_root=str(self.tmp), default_target=str(SAMPLE_TARGET))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_obj.cleanup()

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_create_and_update_project_with_github_url(self):
        fake_clone = {
            "target_dir": str(SAMPLE_TARGET), "repo_url": "https://github.com/acme/shop",
            "owner": "acme", "repo": "shop", "title": "acme/shop",
        }
        with mock.patch("agentloop.server.clone_github_repo", return_value=fake_clone) as m:
            st, body = self.req("POST", "/api/projects", {"github_url": "https://github.com/acme/shop", "api_key": "magpie"})
            self.assertEqual(st, 201)
            p = body["project"]
            self.assertEqual(p["repo_url"], "https://github.com/acme/shop")
            self.assertEqual(p["title"], "acme/shop")
            self.assertEqual(p["target_dir"], str(SAMPLE_TARGET))
            m.assert_called_once()

        # Listed projects also carry repo_url for clean frontend display
        st_l, listed = self.req("GET", "/api/projects")
        self.assertEqual(st_l, 200)
        self.assertTrue(any(x.get("repo_url") == "https://github.com/acme/shop" for x in listed["projects"]))

        # Switch to local directory clears repo_url
        st_u, body_u = self.req("PATCH", f"/api/projects/{p['id']}", {"target_dir": str(SAMPLE_TARGET), "repo_url": ""})
        self.assertEqual(st_u, 200)
        self.assertEqual(body_u["project"].get("repo_url"), "")

        raw = (self.tmp / "projects.json").read_bytes()
        self.assertNotIn(b"api_key", raw)

    def test_invalid_github_url_rejected_400_without_cloning(self):
        # Real clone_github_repo validates URL before spawning any git process, so this never touches network.
        st, body = self.req("POST", "/api/projects", {"github_url": "https://not-github.example.com/a/b"})
        self.assertEqual(st, 400)
        self.assertIn("GitHub", body["detail"])


if __name__ == "__main__":
    unittest.main()
