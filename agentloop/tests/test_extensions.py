"""Offline tests for extension support v1: skill runtime, MCP client and plugin bundles."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

from agentloop.extensions import (
    ExtensionRuntime, McpOverlayStore, extension_overview, extension_write_policy, overlay_path,
)
from agentloop.mcp_client import (
    McpConfigError, MCPManager, content_to_text, convert_input_schema, exposed_tool_name,
    load_mcp_config, parse_mcp_servers,
)
from agentloop.plugins import PluginManager
from agentloop.runtime import AgentLoopRunner, RunConfig, harness_fingerprint
from agentloop.server import create_server
from agentloop.skills_runtime import SkillRuntime
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
FAKE_MCP = str(HERE / "fake_mcp_server.py")
SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


def write_skill(root: Path, name: str, desc: str, body: str = "# Steps\n\n1. do the audit thing\n",
                extra: dict[str, str] | None = None) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {json.dumps(desc)}\n---\n\n{body}", encoding="utf-8",
    )
    for rel, content in (extra or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return d


def fake_stdio_server(**over) -> dict:
    base = {"command": sys.executable, "args": [FAKE_MCP], "env_vars": ["FAKE_MCP_TOKEN"]}
    base.update(over)
    return base


def _env_guard(test: unittest.TestCase) -> None:
    for key, val in (("FAKE_MCP_TOKEN", "tok-123"), ("SECRET_SHOULD_NOT_LEAK", "leak-999")):
        old = os.environ.get(key)
        os.environ[key] = val

        def restore(k=key, v=old):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        test.addCleanup(restore)


class SkillRuntimeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "skills"
        write_skill(self.root, "alpha", "Alpha workflow", extra={
            "reference.md": "reference body", "scripts/run.py": "print('ok')\n",
        })
        write_skill(self.root, "beta", "Beta workflow")
        # invalid: missing description -> excluded
        bad = self.root / "no-desc"
        bad.mkdir()
        (bad / "SKILL.md").write_text("---\nname: no-desc\n---\n\nbody\n", encoding="utf-8")
        # symlinked skill dir -> excluded
        outside = self.tmp / "outside-skill"
        outside.mkdir()
        (outside / "SKILL.md").write_text("---\nname: linked\ndescription: \"x\"\n---\nbody\n", encoding="utf-8")
        (self.root / "linked").symlink_to(outside, target_is_directory=True)

    def test_catalog_brief_and_progressive_reads(self):
        rt = SkillRuntime(self.root)
        names = [e["name"] for e in rt.catalog()]
        self.assertEqual(names, ["alpha", "beta"])
        brief = rt.brief()
        self.assertLessEqual(len(brief), 1800)
        self.assertIn("- alpha: Alpha workflow", brief)
        self.assertNotIn("do the audit thing", brief)  # body is NOT in the always-on brief
        self.assertNotIn("reference body", brief)

        res = rt.read("alpha")
        self.assertTrue(res["ok"], res)
        self.assertIn("do the audit thing", res["body"])
        self.assertIn("reference.md", res["files"])
        self.assertIn("scripts/run.py", res["files"])
        self.assertIn("不是源码证据", res["note"])

        ref = rt.read_file("alpha", "reference.md")
        self.assertTrue(ref["ok"], ref)
        self.assertEqual(ref["content"], "reference body")

        for bad_rel in ("../x", "/etc/passwd", "a/../b", "a\\b", ""):
            r = rt.read_file("alpha", bad_rel)
            self.assertFalse(r["ok"], bad_rel)
            self.assertEqual(r["error"], "invalid_path", (bad_rel, r))
        self.assertEqual(rt.read("missing")["error"], "skill_not_found")
        self.assertEqual(rt.read("Bad_Name")["error"], "invalid_skill_name")

        (self.root / "alpha" / "link.md").symlink_to(self.tmp / "outside-skill" / "SKILL.md")
        self.assertFalse(rt.read_file("alpha", "link.md")["ok"])

    def test_fingerprint_tracks_skill_catalog(self):
        runs = self.tmp / "runs"
        r1 = AgentLoopRunner("run_s1", "skill fp", SAMPLE_TARGET, runs / "run_s1", backend_name="scripted", backend=ScriptedBackend(),
                             skills_root=self.root, plugins_root=self.tmp / "no-plugins",
                             mcp_config=self.tmp / "no-mcp.json", config={})
        r1.prepare()
        h1 = r1.harness_fingerprint
        r1._close_extensions()
        r1.store.close()
        base = harness_fingerprint(RunConfig())
        self.assertNotEqual(h1["skills_sha"], base["skills_sha"])
        self.assertEqual(h1["mcp_sha"], base["mcp_sha"])

        write_skill(self.root, "alpha", "Alpha workflow v2")
        r2 = AgentLoopRunner("run_s2", "skill fp", SAMPLE_TARGET, runs / "run_s2", backend_name="scripted", backend=ScriptedBackend(),
                             skills_root=self.root, plugins_root=self.tmp / "no-plugins",
                             mcp_config=self.tmp / "no-mcp.json", config={})
        r2.prepare()
        self.assertNotEqual(r2.harness_fingerprint["skills_sha"], h1["skills_sha"])
        r2._close_extensions()
        r2.store.close()


class McpConfigTests(unittest.TestCase):
    def test_parse_valid_stdio_and_http(self):
        specs = parse_mcp_servers({"servers": {
            "local-tools": {"command": sys.executable, "args": ["srv.py"], "env_vars": ["API_TOKEN"]},
            "remote-docs": {"url": "https://mcp.example.com/mcp", "bearer_token_env_var": "DOCS_TOKEN",
                            "trust": "full", "enabled_tools": ["search"], "disabled_tools": ["delete"],
                            "roles": ["lead", "hunter"], "max_tools": 99},
        }})
        by = {s.name: s for s in specs}
        self.assertEqual(by["local-tools"].transport, "stdio")
        self.assertEqual(by["local-tools"].trust, "read-only")
        self.assertEqual(by["local-tools"].roles, ("lead", "recon", "hunter", "trace"))
        self.assertEqual(by["remote-docs"].transport, "http")
        self.assertEqual(by["remote-docs"].trust, "full")
        self.assertEqual(by["remote-docs"].max_tools, 12)
        self.assertEqual(by["remote-docs"].enabled_tools, ("search",))

    def test_rejections(self):
        bad_payloads = [
            {"servers": {"x": {"command": "x", "env": {"K": "v"}}}},            # inline env
            {"servers": {"x": {"command": "x", "env_vars": ["bad-name"]}}},
            {"servers": {"x": {"command": "x", "roles": ["verifier"]}}},        # reviewer roles clamped out
            {"servers": {"x": {"url": "http://mcp.example.com/mcp"}}},        # remote plain http
            {"servers": {"x": {"url": "https://u:p@mcp.example.com/mcp"}}},   # creds in url
            {"servers": {"x": {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "x"}}}},
            {"servers": {"x": {"command": "x", "trust": "whatever"}}},
            {"servers": {"Bad_Name": {"command": "x"}}},
            {"servers": {"x": {"transport": "stdio"}}},
            {"servers": {"x": {"command": "x", "tool_timeout_sec": 9999}}},
        ]
        for payload in bad_payloads:
            with self.assertRaises(McpConfigError, msg=json.dumps(payload)):
                parse_mcp_servers(payload)
        # loopback http is allowed
        ok = parse_mcp_servers({"servers": {"local": {"url": "http://127.0.0.1:9000/mcp"}}})
        self.assertEqual(ok[0].transport, "http")

    def test_load_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mcp_servers.json"
            self.assertEqual(load_mcp_config(p), [])
            p.write_text("{not json", encoding="utf-8")
            with self.assertRaises(McpConfigError):
                load_mcp_config(p)

    def test_pure_helpers(self):
        self.assertEqual(exposed_tool_name("srv", "read.echo/x"), "mcp__srv__read_echo_x")
        long_name = exposed_tool_name("srv", "t" * 100)
        self.assertLessEqual(len(long_name), 64)
        self.assertTrue(long_name.startswith("mcp__srv__"))
        schema = convert_input_schema({"type": "object", "properties": {"a": {"type": "string"}},
                                       "required": ["a", "ghost"], "additionalProperties": False})
        self.assertEqual(schema["required"], ["a"])
        self.assertFalse(schema["additionalProperties"])
        self.assertIsNone(convert_input_schema({"type": "object", "properties": {"x": {"description": "y" * 20000}}}))
        text = content_to_text({"content": [
            {"type": "text", "text": "hello"},
            {"type": "resource", "resource": {"uri": "file://x", "text": "res"}},
            {"type": "image", "mimeType": "image/png"},
        ]})
        self.assertIn("hello", text)
        self.assertIn("res", text)
        self.assertIn("image content omitted", text)


class McpStdioTests(unittest.TestCase):
    def setUp(self):
        _env_guard(self)

    def _specs(self, **over):
        return parse_mcp_servers({"servers": {"srv": fake_stdio_server(**over)}})

    def test_readonly_trust_filters_tools_env_isolated_and_status_redacted(self):
        mgr = MCPManager(self._specs()).connect_all()
        self.addCleanup(mgr.close_all)
        names = mgr.tool_names()
        self.assertIn("mcp__srv__read_echo", names)
        self.assertIn("mcp__srv__slow_tool", names)
        self.assertIn("mcp__srv__broken_tool", names)
        self.assertIn("mcp__srv__bad_name_tool", names)
        self.assertNotIn("mcp__srv__write_note", names)       # not readOnlyHint under read-only trust
        self.assertNotIn("mcp__srv__big_schema_tool", names)  # oversized schema skipped
        status = mgr.status()
        srv = status["servers"][0]
        self.assertEqual(srv["state"], "ok")
        self.assertEqual(srv["skipped"].get("not_read_only"), 1)
        self.assertEqual(srv["skipped"].get("invalid"), 1)
        dumped = json.dumps(status, ensure_ascii=False)
        self.assertNotIn("tok-123", dumped)
        self.assertNotIn("leak-999", dumped)

        res = mgr.call("mcp__srv__read_echo", {"text": "hi-mcp"}, role="lead")
        self.assertTrue(res["ok"], res)
        payload = json.loads(res["content"])
        self.assertEqual(payload["echo"], "hi-mcp")
        self.assertEqual(payload["env"]["FAKE_MCP_TOKEN"], "tok-123")
        self.assertIsNone(payload["env"]["SECRET_SHOULD_NOT_LEAK"])
        self.assertTrue(payload["env"]["PATH"])
        self.assertIn("不可信", res["note"])

        # role gating: reviewers / reproducer / critic never get MCP tools
        for role in ("verifier", "record_verifier", "critic", "reproducer"):
            self.assertEqual(mgr.schemas_for_role(role), [], role)
            denied = mgr.call("mcp__srv__read_echo", {"text": "x"}, role=role)
            self.assertFalse(denied["ok"])
            self.assertEqual(denied["error"], "role_forbidden")
        self.assertTrue(mgr.schemas_for_role("lead"))
        self.assertTrue(mgr.schemas_for_role("hunter"))
        self.assertTrue(mgr.tools_sha())
        self.assertEqual(mgr.call("mcp__srv__nope", {}, role="lead")["error"], "mcp_tool_not_found")

    def test_full_trust_exposes_write_tools_and_allow_deny_filters(self):
        mgr = MCPManager(self._specs(trust="full")).connect_all()
        self.addCleanup(mgr.close_all)
        self.assertIn("mcp__srv__write_note", mgr.tool_names())
        res = mgr.call("mcp__srv__write_note", {"note": "abc"}, role="hunter")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["content"], "noted: abc")

        only = MCPManager(self._specs(enabled_tools=["read_echo", "write_note"], trust="full")).connect_all()
        self.addCleanup(only.close_all)
        self.assertEqual(only.tool_names(), ["mcp__srv__read_echo", "mcp__srv__write_note"])
        blocked = MCPManager(self._specs(disabled_tools=["read_echo"])).connect_all()
        self.addCleanup(blocked.close_all)
        self.assertNotIn("mcp__srv__read_echo", blocked.tool_names())

    def test_timeout_rpc_error_and_broken_server_are_soft_failures(self):
        mgr = MCPManager(self._specs(tool_timeout_sec=1.0)).connect_all()
        self.addCleanup(mgr.close_all)
        t0 = time.monotonic()
        res = mgr.call("mcp__srv__slow_tool", {"seconds": 3}, role="lead")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "mcp_call_failed")
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertIn("timeout", res["detail"].lower())

        err = mgr.call("mcp__srv__broken_tool", {}, role="lead")
        self.assertFalse(err["ok"])
        # the single-threaded fake server is still sleeping for slow_tool; use a fresh server for RPC errors
        mgr2 = MCPManager(self._specs(tool_timeout_sec=10.0)).connect_all()
        self.addCleanup(mgr2.close_all)
        err = mgr2.call("mcp__srv__broken_tool", {}, role="lead")
        self.assertFalse(err["ok"])
        self.assertEqual(err["error"], "mcp_call_failed")
        self.assertIn("intentional failure", err["detail"])

        broken = MCPManager(self._specs(command="/nonexistent/mcp-binary-xyz")).connect_all()
        self.addCleanup(broken.close_all)
        self.assertEqual(broken.tool_names(), [])
        st = broken.status()["servers"][0]
        self.assertEqual(st["state"], "error")
        self.assertTrue(st["error"])


class _FakeHttpHandler(BaseHTTPRequestHandler):
    seen_auth: list[str] = []
    seen_session: list[str] = []

    def log_message(self, *args):  # silence test output
        return None

    def _send(self, code: int, body: dict | None = None, *, ctype: str = "application/json",
              extra_headers: dict[str, str] | None = None) -> None:
        raw = b"" if body is None else json.dumps(body).encode("utf-8")
        self.send_response(code)
        if body is not None:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        msg = json.loads(self.rfile.read(length).decode("utf-8"))
        type(self).seen_auth.append(self.headers.get("Authorization") or "")
        method = msg.get("method")
        rid = msg.get("id")
        if method == "initialize":
            self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-http", "version": "0.1"},
            }}, extra_headers={"Mcp-Session-Id": "sess-1"})
            return
        if method == "notifications/initialized":
            self._send(202)
            return
        if method == "tools/list":
            type(self).seen_session.append(self.headers.get("Mcp-Session-Id") or "")
            payload = json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [{
                "name": "http_echo", "description": "Echo over HTTP",
                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
                "annotations": {"readOnlyHint": True},
            }]}})
            sse = ("event: message\ndata: " + payload + "\n\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return
        if method == "tools/call":
            args = (msg.get("params") or {}).get("arguments") or {}
            self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "http:" + str(args.get("text"))}]}})
            return
        self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}})


class McpHttpTests(unittest.TestCase):
    def test_streamable_http_sse_session_and_bearer_env(self):
        _FakeHttpHandler.seen_auth = []
        _FakeHttpHandler.seen_session = []
        server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHttpHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        old = os.environ.get("HTTP_MCP_TOKEN")
        os.environ["HTTP_MCP_TOKEN"] = "http-secret-token"
        self.addCleanup(lambda: os.environ.pop("HTTP_MCP_TOKEN", None) if old is None else os.environ.__setitem__("HTTP_MCP_TOKEN", old))

        url = f"http://127.0.0.1:{server.server_address[1]}/mcp"
        specs = parse_mcp_servers({"servers": {"docs": {"url": url, "bearer_token_env_var": "HTTP_MCP_TOKEN"}}})
        mgr = MCPManager(specs).connect_all()
        self.addCleanup(mgr.close_all)
        self.assertEqual(mgr.tool_names(), ["mcp__docs__http_echo"])
        res = mgr.call("mcp__docs__http_echo", {"text": "yo"}, role="lead")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["content"], "http:yo")
        self.assertTrue(_FakeHttpHandler.seen_auth and all(a == "Bearer http-secret-token" for a in _FakeHttpHandler.seen_auth))
        self.assertIn("sess-1", _FakeHttpHandler.seen_session)
        self.assertNotIn("http-secret-token", json.dumps(mgr.status(), ensure_ascii=False))


class PluginTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.runs = self.tmp / "runs"
        self.plugins_root = self.tmp / "plugins"
        self.demo = self.plugins_root / "demo"
        (self.demo / "skills" / "demo-skill").mkdir(parents=True)
        (self.demo / "plugin.json").write_text(json.dumps({
            "name": "demo", "version": "1.0.0", "description": "Demo plugin",
        }), encoding="utf-8")
        (self.demo / "skills" / "demo-skill" / "SKILL.md").write_text(
            '---\nname: demo-skill\ndescription: "Plugin-provided workflow"\n---\n\n# Demo\n\n1. plugin step\n',
            encoding="utf-8",
        )
        (self.demo / "mcp.json").write_text(json.dumps({"servers": {"fake": fake_stdio_server()}}), encoding="utf-8")

    def test_untrusted_then_trusted_then_changed(self):
        pm = PluginManager(self.plugins_root, runs_root=self.runs)
        scan = pm.scan()
        self.assertEqual(scan["plugins"][0]["state"], "untrusted")
        self.assertEqual(scan["skill_entries"], [])
        self.assertEqual(scan["mcp_specs"], [])

        res = pm.trust("demo")
        self.assertEqual(len(res["sha256"]), 64)
        scan = pm.scan()
        self.assertEqual(scan["plugins"][0]["state"], "trusted")
        self.assertEqual([e["name"] for e in scan["skill_entries"]], ["demo:demo-skill"])
        self.assertEqual([s.name for s in scan["mcp_specs"]], ["plugin-demo-fake"])
        self.assertEqual(scan["plugins"][0]["skills"], ["demo:demo-skill"])
        self.assertEqual(scan["plugins"][0]["mcp_servers"], ["plugin-demo-fake"])
        self.assertTrue((self.runs / "_settings" / "plugins.json").is_file())

        # any change to trusted content invalidates trust
        (self.demo / "skills" / "demo-skill" / "SKILL.md").write_text(
            '---\nname: demo-skill\ndescription: "Plugin-provided workflow"\n---\n\n# Demo\n\n1. changed step\n',
            encoding="utf-8",
        )
        scan = pm.scan()
        self.assertEqual(scan["plugins"][0]["state"], "changed")
        self.assertEqual(scan["skill_entries"], [])
        self.assertEqual(scan["mcp_specs"], [])

        self.assertTrue(pm.untrust("demo"))
        self.assertEqual(pm.scan()["plugins"][0]["state"], "untrusted")

    def test_runtime_merges_plugin_skill_and_namespaced_server(self):
        PluginManager(self.plugins_root, runs_root=self.runs).trust("demo")
        _env_guard(self)
        ext = ExtensionRuntime(self.runs, skills_root=self.tmp / "no-project-skills",
                               plugins_root=self.plugins_root, mcp_config=self.tmp / "no-mcp.json").connect()
        self.addCleanup(ext.close)
        self.assertEqual([e["name"] for e in ext.skills.catalog()], ["demo:demo-skill"])
        self.assertTrue(ext.skills.read("demo:demo-skill")["ok"])
        self.assertIn("mcp__plugin-demo-fake__read_echo", ext.mcp.tool_names())

    def test_invalid_manifest_and_mcp_json(self):
        bad = self.plugins_root / "broken"
        bad.mkdir()
        (bad / "plugin.json").write_text(json.dumps({"name": "other-name"}), encoding="utf-8")
        bad2 = self.plugins_root / "bad-mcp"
        bad2.mkdir()
        (bad2 / "plugin.json").write_text(json.dumps({"name": "bad-mcp"}), encoding="utf-8")
        (bad2 / "mcp.json").write_text("{not json", encoding="utf-8")
        pm = PluginManager(self.plugins_root, runs_root=self.runs)
        by = {p["name"]: p for p in pm.scan()["plugins"]}
        self.assertEqual(by["broken"]["state"], "invalid")
        self.assertEqual(by["bad-mcp"]["state"], "invalid")
        with self.assertRaises(ValueError):
            pm.trust("broken")

    def test_overview_is_process_free_and_sanitised(self):
        PluginManager(self.plugins_root, runs_root=self.runs).trust("demo")
        cfg = self.tmp / "mcp_servers.json"
        cfg.write_text(json.dumps({"servers": {
            "remote": {"url": "http://127.0.0.1:9/mcp?token=leak-query", "bearer_token_env_var": "REMOTE_TOKEN"},
            "local": fake_stdio_server(),
        }}), encoding="utf-8")
        ov = extension_overview(self.runs, skills_root=self.tmp / "no-project-skills",
                                plugins_root=self.plugins_root, mcp_config=cfg)
        dumped = json.dumps(ov, ensure_ascii=False)
        self.assertNotIn("leak-query", dumped)
        self.assertNotIn("tok-123", dumped)
        names = [s["name"] for s in ov["mcp"]["servers"]]
        self.assertIn("local", names)
        self.assertIn("plugin-demo-fake", names)
        self.assertEqual([p["state"] for p in ov["plugins"]], ["trusted"])
        self.assertEqual([e["name"] for e in ov["skills"]["catalog"]], ["demo:demo-skill"])


class RunnerExtensionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        _env_guard(self)
        self.skills_root = self.tmp / "skills"
        write_skill(self.skills_root, "audit-helpers", "Helper audit workflow")
        self.mcp_cfg = self.tmp / "mcp_servers.json"
        self.mcp_cfg.write_text(json.dumps({"servers": {"srv": fake_stdio_server()}}), encoding="utf-8")
        self.plugins_root = self.tmp / "plugins"
        self.plugins_root.mkdir()

    def _runner(self, backend, run_id):
        return AgentLoopRunner(
            run_id, "extension test", SAMPLE_TARGET, self.tmp / "runs" / run_id,
            backend_name="openai", backend=backend, skills_root=self.skills_root,
            mcp_config=self.mcp_cfg, plugins_root=self.plugins_root,
            config={"require_phase_obligations": False},
        )

    def test_runner_injects_skill_brief_and_mcp_tools_only_for_allowed_roles(self):
        class EchoBackend:
            model = "fake"

            def __init__(self):
                self.calls = 0
                self.tools_seen: list[str] = []
                self.sys_prompt = ""
                self.tool_content = ""

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                if self.calls == 1:
                    self.tools_seen = [t["name"] for t in tools]
                    self.sys_prompt = messages[0]["content"]
                    return {"content": "", "usage": {"total": 10}, "finish_reason": "tool_calls",
                            "tool_calls": [{"id": "c1", "name": "mcp__srv__read_echo", "arguments": {"text": "hello-mcp"}}]}
                if self.calls == 2:
                    self.tool_content = str(messages[-1].get("content") or "")
                return {"content": "", "usage": {"total": 10}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": f"c{self.calls}", "name": "finish", "arguments": {"summary": "done"}}]}

        backend = EchoBackend()
        r = self._runner(backend, "run_ext1")
        report = r.run()
        self.assertIn("SKILLS_AVAILABLE", backend.sys_prompt)
        self.assertIn("- audit-helpers: Helper audit workflow", backend.sys_prompt)
        self.assertIn("read_skill", backend.tools_seen)
        self.assertIn("read_skill_file", backend.tools_seen)
        self.assertIn("mcp__srv__read_echo", backend.tools_seen)
        self.assertNotIn("mcp__srv__write_note", backend.tools_seen)
        self.assertIn("hello-mcp", backend.tool_content)
        self.assertIn(report["status"], ("completed", "completed_with_residuals"))
        base = harness_fingerprint(RunConfig())
        self.assertNotEqual(report["harness"]["skills_sha"], base["skills_sha"])
        self.assertNotEqual(report["harness"]["mcp_sha"], base["mcp_sha"])
        self.assertIsNone(r._ext)  # subprocess + state cleaned up after run

    def test_exec_tool_gates_read_skill_and_mcp_by_role(self):
        class NoopBackend:
            model = "fake"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                return {"content": "", "usage": {"total": 1}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": "c", "name": "finish", "arguments": {"summary": "done"}}]}

        r = self._runner(NoopBackend(), "run_ext2")
        r.prepare()
        try:
            sk = r._exec_tool("ag_h", "hunter", 1, False, "read_skill", {"name": "audit-helpers"}, [])
            self.assertTrue(sk["ok"], sk)
            self.assertIn("do the audit thing", sk["body"])
            bad = r._exec_tool("ag_h", "hunter", 1, False, "read_skill_file", {"name": "audit-helpers", "path": "../x"}, [])
            self.assertEqual(bad["error"], "invalid_path")
            ok_call = r._exec_tool("ag_l", "lead", 0, True, "mcp__srv__read_echo", {"text": "x"}, [])
            self.assertTrue(ok_call["ok"], ok_call)
            denied = r._exec_tool("ag_v", "verifier", 1, False, "mcp__srv__read_echo", {"text": "x"}, [])
            self.assertEqual(denied["error"], "role_forbidden")
            unknown = r._exec_tool("ag_v", "verifier", 1, False, "mcp__srv__nope", {}, [])
            self.assertEqual(unknown["error"], "mcp_tool_not_found")
        finally:
            r._close_extensions()
            r.store.close()


class ExtensionApiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        _env_guard(self)
        old_flag = os.environ.pop("AGENTLOOP_ALLOW_EXTENSION_WRITE", None)
        if old_flag is not None:
            self.addCleanup(lambda: os.environ.__setitem__("AGENTLOOP_ALLOW_EXTENSION_WRITE", old_flag))
        self.runs_root = self.tmp / "runs"
        self.skills_root = self.tmp / "skills"
        write_skill(self.skills_root, "api-skill", "Skill seen by the console")
        self.cfg = self.tmp / "mcp_servers.json"
        self.cfg.write_text(json.dumps({"servers": {
            "srv": fake_stdio_server(),
            "remote": {"url": "http://127.0.0.1:9/mcp?token=leak-query", "bearer_token_env_var": "REMOTE_TOKEN"},
        }}), encoding="utf-8")
        self.plugins_root = self.tmp / "plugins"
        demo = self.plugins_root / "demo"
        (demo / "skills" / "demo-skill").mkdir(parents=True)
        (demo / "plugin.json").write_text(json.dumps({
            "name": "demo", "version": "0.2.0", "description": "Demo plugin for API tests",
        }), encoding="utf-8")
        (demo / "skills" / "demo-skill" / "SKILL.md").write_text(
            '---\nname: demo-skill\ndescription: "Demo skill"\n---\n\n# Demo\n\n1. demo step\n', encoding="utf-8",
        )
        (demo / "mcp.json").write_text(json.dumps({"servers": {"fake": fake_stdio_server()}}), encoding="utf-8")
        self.httpd = create_server(
            "127.0.0.1", 0, runs_root=self.runs_root, default_target=SAMPLE_TARGET,
            auth_enabled=False, skills_root=self.skills_root, plugins_root=self.plugins_root, mcp_config=self.cfg,
        )
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def call(self, method, path, body=None, headers=None, raw=None, content_type=None):
        hdrs = dict(headers or {})
        data = None
        if raw is not None:
            data = raw
            if content_type:
                hdrs["Content-Type"] = content_type
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                txt = r.read().decode("utf-8")
                return r.status, (json.loads(txt) if txt else {})
        except urllib.error.HTTPError as exc:
            txt = exc.read().decode("utf-8")
            try:
                return exc.code, json.loads(txt)
            except Exception:
                return exc.code, {"raw": txt}

    def _audit_actions(self, limit=40):
        code, data = self.call("GET", f"/api/capabilities/audit?limit={limit}")
        self.assertEqual(code, 200)
        return [(e["kind"], e["target"], e["action"]) for e in data["events"]]

    def test_extensions_endpoint_lists_skills_mcp_and_plugins_without_secrets(self):
        with urllib.request.urlopen(self.base + "/api/extensions", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            raw = resp.read().decode("utf-8")
        data = json.loads(raw)
        self.assertEqual([e["name"] for e in data["skills"]["catalog"]], ["api-skill"])  # untrusted plugin skill hidden
        self.assertEqual([(p["name"], p["state"]) for p in data["plugins"]], [("demo", "untrusted")])
        names = [s["name"] for s in data["mcp"]["servers"]]
        self.assertEqual(names, ["remote", "srv"])
        self.assertNotIn("tok-123", raw)
        self.assertNotIn("leak-999", raw)
        self.assertNotIn("leak-query", raw)
        self.assertIsNone(data["mcp"]["config_error"])
        local = next(s for s in data["mcp"]["servers"] if s["name"] == "srv")
        self.assertEqual(local["trust"], "read-only")
        self.assertEqual(local["env_vars"], ["FAKE_MCP_TOKEN"])
        self.assertEqual(local["source"], "file")
        self.assertFalse(local["overridden"])
        self.assertEqual(data["writes"], {"mcp_tier1": True, "mcp_define": False, "plugin_trust": False})
        self.assertEqual(data["mcp"]["overlay_errors"], [])

    # ------------------------------------------------------------ T1: overlay edit

    def test_mcp_override_put_reset_validation_and_audit(self):
        payload = {
            "enabled": False, "trust": "full", "roles": ["lead", "hunter"],
            "enabled_tools": ["read_echo"], "disabled_tools": ["slow_tool"], "max_tools": 5,
        }
        code, res = self.call("PUT", "/api/extensions/mcp/srv", payload)
        self.assertEqual(code, 200, res)
        srv = res["server"]
        self.assertTrue(srv["overridden"])
        self.assertFalse(srv["enabled"])
        self.assertEqual(srv["trust"], "full")
        self.assertEqual(srv["roles"], ["lead", "hunter"])
        self.assertEqual(srv["enabled_tools"], ["read_echo"])
        self.assertEqual(srv["disabled_tools"], ["slow_tool"])
        self.assertEqual(srv["max_tools"], 5)
        self.assertEqual(res["applies_to"], "new_runs")
        self.assertEqual(res["changed_fields"], sorted(payload))

        ov_path = overlay_path(self.runs_root)
        self.assertTrue(ov_path.is_file())
        self.assertEqual(ov_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(ov_path.read_text(encoding="utf-8"))["servers"]["srv"]["trust"], "full")

        code, data = self.call("GET", "/api/extensions")
        self.assertEqual(code, 200)
        by = {s["name"]: s for s in data["mcp"]["servers"]}
        self.assertTrue(by["srv"]["overridden"])
        self.assertFalse(by["remote"]["overridden"])
        self.assertIn(("mcp", "srv", "update"), self._audit_actions())

        # invalid patches: executable definition fields and value errors are rejected without touching the overlay
        before = ov_path.read_text(encoding="utf-8")
        for bad in (
            {"command": "/bin/sh"}, {"args": ["-c", "id"]}, {"url": "http://127.0.0.1:1/x"},
            {"env_vars": ["X"]}, {"transport": "http"}, {"roles": ["verifier"]},
            {"trust": "whatever"}, {"max_tools": 99}, {"max_tools": True}, {"enabled": "yes"},
            {"enabled_tools": "read_echo"}, {}, {"unknown": 1},
        ):
            code, err = self.call("PUT", "/api/extensions/mcp/srv", bad)
            self.assertEqual(code, 400, (bad, err))
        self.assertEqual(self.call("PUT", "/api/extensions/mcp/nope", {"enabled": False})[0], 404)
        self.assertEqual(self.call("PUT", "/api/extensions/mcp/..%2Fescape", {"enabled": False})[0], 404)
        self.assertEqual(ov_path.read_text(encoding="utf-8"), before)

        # CSRF / content-type guards still apply on extension writes
        code, _ = self.call("PUT", "/api/extensions/mcp/srv", {"enabled": True}, headers={"Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        code, _ = self.call("PUT", "/api/extensions/mcp/srv", raw=b'{"enabled": true}', content_type="text/plain")
        self.assertEqual(code, 415)

        # reset restores the file definition and drops the overlay entry
        code, res = self.call("POST", "/api/extensions/mcp/srv/reset", {})
        self.assertEqual(code, 200, res)
        self.assertFalse(res["server"]["overridden"])
        self.assertTrue(res["server"]["enabled"])
        self.assertEqual(res["server"]["trust"], "read-only")
        self.assertEqual(res["server"]["roles"], ["lead", "recon", "hunter", "trace"])
        self.assertEqual(json.loads(ov_path.read_text(encoding="utf-8"))["servers"], {})
        self.assertIn(("mcp", "srv", "reset"), self._audit_actions())
        self.assertEqual(self.call("POST", "/api/extensions/mcp/srv/reset", {})[0], 404)

    def test_overlay_applies_to_new_runs(self):
        code, res = self.call("PUT", "/api/extensions/mcp/srv", {"trust": "full", "roles": ["hunter"]})
        self.assertEqual(code, 200, res)

        class NoopBackend:
            model = "fake"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                return {"content": "", "usage": {"total": 1}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": "c", "name": "finish", "arguments": {"summary": "done"}}]}

        r = AgentLoopRunner(
            "run_ov", "overlay test", SAMPLE_TARGET, self.runs_root / "run_ov",
            backend_name="openai", backend=NoopBackend(), skills_root=self.skills_root,
            mcp_config=self.cfg, plugins_root=self.plugins_root, config={},
        )
        r.prepare()
        try:
            ext = r._ensure_extensions()
            names = ext.mcp.tool_names()
            self.assertIn("mcp__srv__write_note", names)  # full trust from overlay exposes write tool
            self.assertEqual(ext.mcp.schemas_for_role("lead"), [])   # roles narrowed to hunter
            self.assertTrue(ext.mcp.schemas_for_role("hunter"))
            self.assertEqual(ext.overlay_errors, [])
        finally:
            r._close_extensions()
            r.store.close()

    # ------------------------------------------------------------ T2: plugin trust

    def test_plugin_detail_trust_gate_hash_mismatch_and_untrust(self):
        code, detail = self.call("GET", "/api/extensions/plugins/demo")
        self.assertEqual(code, 200, detail)
        self.assertEqual(detail["state"], "untrusted")
        self.assertEqual(len(detail["sha256"]), 64)
        paths = [f["path"] for f in detail["files"]]
        self.assertIn("skills/demo-skill/SKILL.md", paths)
        self.assertEqual([s["name"] for s in detail["mcp"]], ["plugin-demo-fake"])
        self.assertEqual(detail["mcp"][0]["env_vars"], ["FAKE_MCP_TOKEN"])
        self.assertNotIn("tok-123", json.dumps(detail, ensure_ascii=False))

        # gate closed (auth off, flag off) -> 403 and nothing trusted
        code, err = self.call("POST", "/api/extensions/plugins/demo/trust", {"sha256": detail["sha256"]})
        self.assertEqual(code, 403, err)
        self.assertIn("disabled", err["detail"])
        self.assertEqual(self.call("POST", "/api/extensions/plugins/demo/untrust", {})[0], 403)

        # gate opened by env flag -> hash mismatch 409, missing hash 400, then success
        with mock.patch.dict(os.environ, {"AGENTLOOP_ALLOW_EXTENSION_WRITE": "1"}):
            code, data = self.call("GET", "/api/extensions")
            self.assertTrue(data["writes"]["plugin_trust"])
            code, err = self.call("POST", "/api/extensions/plugins/demo/trust", {"sha256": "0" * 64})
            self.assertEqual(code, 409, err)
            self.assertIn(detail["sha256"], err["detail"])
            self.assertEqual(self.call("POST", "/api/extensions/plugins/demo/trust", {})[0], 400)
            self.assertEqual(self.call("POST", "/api/extensions/plugins/nope/trust", {"sha256": "0" * 64})[0], 404)

            code, res = self.call("POST", "/api/extensions/plugins/demo/trust", {"sha256": detail["sha256"]})
            self.assertEqual(code, 200, res)
            self.assertEqual(res["sha256"], detail["sha256"])
            code, data = self.call("GET", "/api/extensions")
            self.assertEqual([(p["name"], p["state"]) for p in data["plugins"]], [("demo", "trusted")])
            self.assertIn("demo:demo-skill", [e["name"] for e in data["skills"]["catalog"]])
            self.assertIn(("plugin", "demo", "trust"), self._audit_actions())
            code, detail2 = self.call("GET", "/api/extensions/plugins/demo")
            self.assertEqual(detail2["state"], "trusted")
            self.assertEqual(detail2["trusted_sha256"], detail["sha256"])

            code, res = self.call("POST", "/api/extensions/plugins/demo/untrust", {})
            self.assertEqual(code, 200, res)
            self.assertTrue(res["removed"])
            code, data = self.call("GET", "/api/extensions")
            self.assertEqual([(p["name"], p["state"]) for p in data["plugins"]], [("demo", "untrusted")])
            self.assertIn(("plugin", "demo", "untrust"), self._audit_actions())

        self.assertEqual(self.call("GET", "/api/extensions/plugins/nope")[0], 404)

    def test_write_policy_helper(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AGENTLOOP_ALLOW_EXTENSION_WRITE", None)
            self.assertEqual(extension_write_policy(False),
                             {"mcp_tier1": True, "mcp_define": False, "plugin_trust": False})
            self.assertTrue(extension_write_policy(True)["plugin_trust"])
            self.assertFalse(extension_write_policy(False)["mcp_define"])
        with mock.patch.dict(os.environ, {"AGENTLOOP_ALLOW_EXTENSION_WRITE": "1"}):
            self.assertTrue(extension_write_policy(False)["plugin_trust"])


class McpOverlayStoreTests(unittest.TestCase):
    def test_put_load_delete_and_corrupt_overlay_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            store = McpOverlayStore(d)
            self.assertEqual(store.load(), ({}, []))
            store.put("srv", {"enabled": False})
            store.put("srv", {"trust": "full"})
            entries, errors = store.load()
            self.assertEqual(errors, [])
            self.assertEqual(entries, {"srv": {"enabled": False, "trust": "full"}})
            self.assertEqual(store.path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(McpConfigError):
                store.put("srv", {"command": "/bin/sh"})
            self.assertTrue(store.delete("srv"))
            self.assertFalse(store.delete("srv"))

            store.path.write_text("{broken", encoding="utf-8")
            entries, errors = store.load()
            self.assertEqual(entries, {})
            self.assertTrue(errors and "unreadable" in errors[0])
            # non-editable fields hand-written into the overlay are ignored with an error, not applied
            store.path.write_text(json.dumps({"servers": {"srv": {"command": "/bin/sh"}}}), encoding="utf-8")
            entries, errors = store.load()
            self.assertEqual(entries, {})
            self.assertTrue(errors and "non-editable" in errors[0])


if __name__ == "__main__":
    unittest.main()
