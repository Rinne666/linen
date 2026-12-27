from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from agentloop.fs_picker import APPLESCRIPT_CHOOSE_FOLDER, FsPickerError, list_directories, pick_directory_native
from agentloop.server import create_server

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FsPickerUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        (self.tmp / "src-app").mkdir()
        (self.tmp / "Beta").mkdir()
        (self.tmp / ".hidden-dir").mkdir()
        (self.tmp / "notes.txt").write_text("hello", encoding="utf-8")

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_list_directories_filters_files_and_hidden(self):
        data = list_directories(str(self.tmp), str(SAMPLE_TARGET))
        names = [d["name"] for d in data["dirs"]]
        self.assertEqual(names, ["Beta", "src-app"])
        self.assertEqual(data["parent"], str(self.tmp.resolve().parent))
        self.assertEqual(data["path"], str(self.tmp.resolve()))
        self.assertIn("home", data)

        with_hidden = list_directories(str(self.tmp), str(SAMPLE_TARGET), show_hidden=True)
        self.assertIn(".hidden-dir", [d["name"] for d in with_hidden["dirs"]])

    def test_list_directories_errors(self):
        with self.assertRaises(FsPickerError) as ctx1:
            list_directories(str(self.tmp / "does-not-exist"), str(SAMPLE_TARGET))
        self.assertEqual(ctx1.exception.status, 404)

        with self.assertRaises(FsPickerError) as ctx2:
            list_directories(str(self.tmp / "notes.txt"), str(SAMPLE_TARGET))
        self.assertEqual(ctx2.exception.status, 400)

    def test_native_picker_success_trailing_slash_and_argv_safety(self):
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["kwargs"] = kwargs
            return _Proc(0, "/Users/example/My 'Quoted' Repo/\n", "")

        weird_dir = self.tmp / "it's here"
        weird_dir.mkdir()
        weird_default = str(weird_dir)
        res = pick_directory_native(weird_default, platform_name="darwin", runner=fake_run)
        self.assertEqual(res, {"path": "/Users/example/My 'Quoted' Repo", "cancelled": False})
        self.assertEqual(seen["cmd"][-1], weird_default, "default path must be passed as argv item, never interpolated into AppleScript")
        self.assertEqual(seen["cmd"][1], "-e")
        self.assertIn("choose folder", seen["cmd"][2])
        self.assertEqual(Path(seen["cmd"][-1]).is_absolute(), True)

    @unittest.skipUnless(Path("/usr/bin/osacompile").exists(), "macOS osacompile unavailable")
    def test_applescript_compiles_without_running_dialog(self):
        # osacompile ONLY compiles the script into a .scpt file; it never executes choose folder.
        out_scpt = self.tmp / "pick.scpt"
        proc = subprocess.run(
            ["/usr/bin/osacompile", "-o", str(out_scpt)],
            input=APPLESCRIPT_CHOOSE_FOLDER.encode("utf-8"),
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        self.assertTrue(out_scpt.exists())

    def test_native_picker_root_path_keeps_slash(self):
        res = pick_directory_native("", platform_name="darwin", runner=lambda *a, **k: _Proc(0, "/\n"))
        self.assertEqual(res["path"], "/")

    def test_native_picker_cancel_via_token_and_exit_code(self):
        res1 = pick_directory_native("", platform_name="darwin", runner=lambda *a, **k: _Proc(0, "__AGENTLOOP_CANCELLED__\n"))
        self.assertEqual(res1, {"path": None, "cancelled": True})

        res2 = pick_directory_native("", platform_name="darwin", runner=lambda *a, **k: _Proc(1, "", "osascript: User canceled. (-128)"))
        self.assertEqual(res2, {"path": None, "cancelled": True})

    def test_native_picker_unavailable_and_timeout_raise_fallback(self):
        called = []
        with self.assertRaises(FsPickerError) as ctx:
            pick_directory_native("", platform_name="linux", runner=lambda *a, **k: called.append(1))
        self.assertEqual(ctx.exception.status, 503)
        self.assertTrue(ctx.exception.fallback)
        self.assertEqual(called, [], "non-darwin must never spawn osascript")

        with self.assertRaises(FsPickerError) as ctx2:
            pick_directory_native("", platform_name="darwin", runner=lambda *a, **k: _Proc(1, "", "not authorized"))
        self.assertEqual(ctx2.exception.status, 503)
        self.assertTrue(ctx2.exception.fallback)

        def timeout_run(*a, **k):
            raise subprocess.TimeoutExpired(cmd="osascript", timeout=1)

        with self.assertRaises(FsPickerError) as ctx3:
            pick_directory_native("", platform_name="darwin", runner=timeout_run, timeout=1)
        self.assertEqual(ctx3.exception.status, 503)


class FsPickerHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        (self.tmp / "alpha").mkdir()
        (self.tmp / "beta").mkdir()
        (self.tmp / "file.py").write_text("x=1", encoding="utf-8")
        self.runs_tmp_obj = tempfile.TemporaryDirectory()
        self.httpd = create_server("127.0.0.1", 0, runs_root=self.runs_tmp_obj.name, default_target=str(SAMPLE_TARGET))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_obj.cleanup()
        self.runs_tmp_obj.cleanup()

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_http_list_directories_ok_and_error_json(self):
        st, data = self.req("GET", "/api/fs/list?path=" + urllib.parse.quote(str(self.tmp)))
        self.assertEqual(st, 200)
        self.assertEqual([d["name"] for d in data["dirs"]], ["alpha", "beta"])
        self.assertEqual(data["default_target"], str(SAMPLE_TARGET))

        st2, err = self.req("GET", "/api/fs/list?path=" + urllib.parse.quote(str(self.tmp / "missing")))
        self.assertEqual(st2, 404)
        self.assertIn("目录不存在", err["detail"])

    def test_http_pick_dir_success_cancel_and_fallback(self):
        with mock.patch("agentloop.server.pick_directory_native", return_value={"path": "/tmp/picked", "cancelled": False}) as m:
            st, body = self.req("POST", "/api/fs/pick-dir", {"default_path": "/tmp/start"})
            self.assertEqual(st, 200)
            self.assertEqual(body["path"], "/tmp/picked")
            m.assert_called_once_with("/tmp/start")

        with mock.patch("agentloop.server.pick_directory_native", return_value={"path": None, "cancelled": True}):
            st, body = self.req("POST", "/api/fs/pick-dir", {})
            self.assertEqual(st, 200)
            self.assertTrue(body["cancelled"])

        with mock.patch("agentloop.server.pick_directory_native", side_effect=FsPickerError("native disabled", status=503, fallback=True)):
            st, body = self.req("POST", "/api/fs/pick-dir", {})
            self.assertEqual(st, 503)
            self.assertTrue(body["fallback"])
            self.assertEqual(body["detail"], "native disabled")


if __name__ == "__main__":
    unittest.main()
