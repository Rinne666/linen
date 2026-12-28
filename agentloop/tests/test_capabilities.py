"""Offline tests for capability surfaces: tool catalog overrides + SKILL.md library."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from agentloop.capabilities import (
    CapabilityError, SkillStore, apply_tool_overrides, build_tool_catalog,
    parse_skill_md, render_skill_md, validate_tool_override,
)
from agentloop.runtime import AgentLoopRunner, build_tool_schemas
from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class SkillStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "skills"
        self.store = SkillStore(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def test_frontmatter_roundtrip(self):
        meta = {"name": "codeaudit", "description": "Audit: source \"snapshots\"", "license": "AGPL-3.0",
                "compatibility": "python3.11+", "mcps": ["m1", "m2"]}
        text = render_skill_md(meta, "# Title\n\nbody\n")
        parsed, body = parse_skill_md(text)
        self.assertEqual(parsed["name"], "codeaudit")
        self.assertEqual(parsed["description"], 'Audit: source "snapshots"')
        self.assertEqual(parsed["license"], "AGPL-3.0")
        self.assertEqual(parsed["mcps"], ["m1", "m2"])
        self.assertIn("# Title", body)

    def test_create_edit_delete_and_confinement(self):
        res = self.store.create_skill("my-audit", "desc one", "MIT", "py", ["mcp-x"], "# Body\nstep\n")
        self.assertEqual(res["name"], "my-audit")
        self.assertIn("SKILL.md", self.store.list_files("my-audit"))
        skill = self.store.list_skills()[0]
        self.assertEqual(skill["description"], "desc one")
        self.assertEqual(skill["mcps"], ["mcp-x"])

        # name rules
        for bad in ("Bad_Name", "-lead", "a--b", "", "../x", "a/b", "a" * 70):
            with self.assertRaises(CapabilityError) as cm:
                self.store.create_skill(bad, "d")
            self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(CapabilityError) as cm:
            self.store.create_skill("my-audit", "again")
        self.assertEqual(cm.exception.status, 409)
        with self.assertRaises(CapabilityError) as cm:
            self.store.create_skill("no-desc", "   ")
        self.assertEqual(cm.exception.status, 400)

        # nested file write/read
        self.store.write_file("my-audit", "scripts/poc.py", "print('hi')\n")
        self.assertEqual(self.store.read_file("my-audit", "scripts/poc.py")["content"], "print('hi')\n")
        files = self.store.read_file("my-audit", "SKILL.md")
        self.assertIn("desc one", files["content"])

        # path traversal / absolute / backslash / symlink rejected
        outside = Path(self._tmp.name) / "secret.txt"
        outside.write_text("secret", encoding="utf-8")
        for bad_rel in ("../secret.txt", "/etc/passwd", "scripts/../../x", "scripts\\poc.py", "a/./b", ""):
            for op in ("read", "write", "delete"):
                with self.assertRaises(CapabilityError) as cm:
                    if op == "read":
                        self.store.read_file("my-audit", bad_rel)
                    elif op == "write":
                        self.store.write_file("my-audit", bad_rel, "x")
                    else:
                        self.store.delete_file("my-audit", bad_rel)
                self.assertIn(cm.exception.status, (400, 404), f"{op} {bad_rel!r}")
        os.symlink(str(outside), str(self.root / "my-audit" / "link.txt"))
        with self.assertRaises(CapabilityError) as cm:
            self.store.read_file("my-audit", "link.txt")
        self.assertEqual(cm.exception.status, 400)
        self.assertNotIn("link.txt", self.store.list_files("my-audit"))

        # SKILL.md delete blocked, invalid rewrite rejected without clobbering
        with self.assertRaises(CapabilityError) as cm:
            self.store.delete_file("my-audit", "SKILL.md")
        self.assertEqual(cm.exception.status, 400)
        before = self.store.read_file("my-audit", "SKILL.md")["content"]
        with self.assertRaises(CapabilityError) as cm:
            self.store.write_file("my-audit", "SKILL.md", "---\nname: my-audit\n---\nno description\n")
        self.assertEqual(cm.exception.status, 400)
        self.assertEqual(self.store.read_file("my-audit", "SKILL.md")["content"], before)

        # meta update preserves body and files
        self.store.update_meta("my-audit", {"description": "desc two", "mcps": ["m2"]})
        skill = self.store.list_skills()[0]
        self.assertEqual(skill["description"], "desc two")
        self.assertEqual(skill["mcps"], ["m2"])
        self.assertIn("# Body", self.store.read_file("my-audit", "SKILL.md")["content"])
        with self.assertRaises(CapabilityError) as cm:
            self.store.update_meta("my-audit", {"description": "  "})
        self.assertEqual(cm.exception.status, 400)

        self.store.delete_file("my-audit", "scripts/poc.py")
        with self.assertRaises(CapabilityError) as cm:
            self.store.read_file("my-audit", "scripts/poc.py")
        self.assertEqual(cm.exception.status, 404)
        self.store.delete_skill("my-audit")
        self.assertEqual(self.store.list_skills(), [])
        with self.assertRaises(CapabilityError) as cm:
            self.store.delete_skill("my-audit")
        self.assertEqual(cm.exception.status, 404)

    def test_binary_and_oversize_rejected(self):
        self.store.create_skill("bin-audit", "desc")
        (self.root / "bin-audit" / "blob.bin").write_bytes(b"\xff\xfe\x00\x01")
        with self.assertRaises(CapabilityError) as cm:
            self.store.read_file("bin-audit", "blob.bin")
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(CapabilityError) as cm:
            self.store.write_file("bin-audit", "big.txt", "x" * (600 * 1024))
        self.assertEqual(cm.exception.status, 400)


class ToolCatalogTests(unittest.TestCase):
    def test_catalog_roles_invariants(self):
        catalog = {t["key"]: t for t in build_tool_catalog()}
        for key in ("list_files", "read_code_slice", "grep_source", "report_fact", "finish", "verify_runtime",
                    "spawn_reviewers", "spawn_subagent", "finish_subagent"):
            self.assertIn(key, catalog, key)
        self.assertEqual(catalog["finish"]["roles"], ["lead"])
        self.assertEqual(catalog["spawn_reviewers"]["roles"], ["lead"])
        self.assertNotIn("lead", catalog["report_fact"]["roles"])
        self.assertNotIn("reproducer", catalog["report_fact"]["roles"])
        self.assertEqual(catalog["verify_runtime"]["roles"], ["reproducer"])
        self.assertIn("verifier", catalog["report_fact"]["roles"])
        self.assertTrue(catalog["report_fact"]["security_critical"])
        self.assertFalse(catalog["list_files"]["security_critical"])

    def test_override_validation_and_apply(self):
        base = {
            "key": "x", "description": "base desc",
            "schema": {"type": "object", "required": ["a"], "properties": {
                "a": {"type": "string", "description": "orig"},
                "n": {"type": "integer", "default": 2},
                "arr": {"type": "array", "items": {"type": "string"}},
            }},
        }
        desc, params = validate_tool_override(base, "new desc", {
            "a": {"description": "new a", "has_default": True, "default": "abc"},
            "n": {"description": "", "has_default": False},
            "arr": {"description": "still editable description"},
        })
        self.assertEqual(desc, "new desc")
        self.assertEqual(params["a"]["default"], "abc")
        self.assertIs(params["n"]["has_default"], False)
        out = apply_tool_overrides([{"name": "x", "description": "base desc", "parameters": base["schema"]}], {"x": {"description": desc, "params": params}})[0]
        props = out["parameters"]["properties"]
        self.assertEqual(out["description"], "new desc")
        self.assertEqual(props["a"]["description"], "new a")
        self.assertEqual(props["a"]["default"], "abc")
        self.assertNotIn("default", props["n"])
        self.assertEqual(out["parameters"]["required"], ["a"])
        # original untouched
        self.assertNotIn("default", base["schema"]["properties"]["a"])

        with self.assertRaises(CapabilityError) as cm:
            validate_tool_override(base, "d", {"unknown": {"description": "x"}})
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(CapabilityError) as cm:
            validate_tool_override(base, "d", {"arr": {"has_default": True, "default": []}})
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(CapabilityError) as cm:
            validate_tool_override(base, "d", {"n": {"has_default": True, "default": "not-int"}})
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(CapabilityError) as cm:
            validate_tool_override(base, 123, {})
        self.assertEqual(cm.exception.status, 400)


class CapabilityHttpTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.runs_root = self.tmp / "runs"
        self.skills_root = self.tmp / "skills"
        self.skills_root.mkdir()
        self.httpd = create_server(
            "127.0.0.1", 0, runs_root=self.runs_root, default_target=SAMPLE_TARGET,
            auth_enabled=False, skills_root=self.skills_root,
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._tmp.cleanup()

    def call(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read()
                return r.status, (json.loads(raw.decode("utf-8")) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw.decode("utf-8"))
            except Exception:
                return exc.code, {"raw": raw.decode("utf-8", "replace")}

    def test_tools_read_write_reset_audit_and_runtime_apply(self):
        code, data = self.call("GET", "/api/tools")
        self.assertEqual(code, 200)
        tools = {t["key"]: t for t in data["tools"]}
        self.assertIn("list_files", tools)
        self.assertEqual(tools["finish"]["roles"], ["lead"])
        self.assertTrue(tools["report_fact"]["security_critical"])
        self.assertFalse(tools["list_files"]["overridden"])
        base_desc = tools["list_files"]["description"]
        base_schema = tools["list_files"]["schema"]

        # PUT valid override: description + scalar parameter description/default
        code, res = self.call("PUT", "/api/tools/list_files", {
            "description": "List frozen snapshot files (effective override).",
            "params": {"pattern": {"description": "glob such as **/*.py", "has_default": True, "default": "**/*.py"}},
        })
        self.assertEqual(code, 200, res)
        tool = res["tool"]
        self.assertTrue(tool["overridden"])
        self.assertEqual(tool["description"], "List frozen snapshot files (effective override).")
        self.assertEqual(tool["schema"]["properties"]["pattern"]["description"], "glob such as **/*.py")
        self.assertEqual(tool["schema"]["properties"]["pattern"]["default"], "**/*.py")
        self.assertEqual(tool["base_description"], base_desc)
        self.assertEqual(tool["base_schema"], base_schema)
        self.assertEqual(tool["roles"], tools["list_files"]["roles"])
        self.assertEqual(tool["schema"]["required"], base_schema["required"])

        # Runtime picks up overrides for newly created runs from runs_root/_settings.
        runner = AgentLoopRunner("run_cap", "cap test", SAMPLE_TARGET, self.runs_root / "run_cap", backend_name="scripted", backend=ScriptedBackend())
        try:
            self.assertIn("list_files", runner._tool_overrides)
            eff = apply_tool_overrides(build_tool_schemas("hunter", 1, False, 3, True), runner._tool_overrides)
            lf = next(s for s in eff if s["name"] == "list_files")
            self.assertEqual(lf["description"], "List frozen snapshot files (effective override).")
            self.assertEqual(lf["parameters"]["properties"]["pattern"]["default"], "**/*.py")
        finally:
            runner.store.close()

        # Invalid edits rejected
        self.assertEqual(self.call("PUT", "/api/tools/nope_tool", {"description": "x"})[0], 404)
        self.assertEqual(self.call("PUT", "/api/tools/list_files", {"description": "x", "params": {"nope": {"description": "y"}}})[0], 400)
        self.assertEqual(self.call("PUT", "/api/tools/spawn_subagents", {"description": "x", "params": {"tasks": {"has_default": True, "default": []}}})[0], 400)
        self.assertEqual(self.call("PUT", "/api/tools/list_files", {"description": 5})[0], 400)

        # Reset restores code defaults
        code, res = self.call("POST", "/api/tools/list_files/reset", {})
        self.assertEqual(code, 200)
        self.assertFalse(res["tool"]["overridden"])
        self.assertEqual(res["tool"]["description"], base_desc)
        self.assertNotIn("default", res["tool"]["schema"]["properties"]["pattern"])

        code, audit = self.call("GET", "/api/capabilities/audit?limit=10")
        self.assertEqual(code, 200)
        actions = [(e["kind"], e["target"], e["action"]) for e in audit["events"]]
        self.assertIn(("tool", "list_files", "override"), actions)
        self.assertIn(("tool", "list_files", "reset"), actions)

    def test_skills_http_crud_and_traversal(self):
        code, res = self.call("POST", "/api/skills", {
            "name": "snap-audit", "description": "Snapshot audit helper", "license": "AGPL-3.0",
            "mcps": ["m1"], "instructions": "# Steps\n\n1. recon\n",
        })
        self.assertEqual(code, 201, res)
        self.assertEqual(self.call("POST", "/api/skills", {"name": "snap-audit", "description": "dup"})[0], 409)
        self.assertEqual(self.call("POST", "/api/skills", {"name": "Bad_Name", "description": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/api/skills", {"name": "ok-name", "description": ""})[0], 400)

        code, data = self.call("GET", "/api/skills")
        self.assertEqual(code, 200)
        names = [s["name"] for s in data["skills"]]
        self.assertIn("snap-audit", names)
        sk = next(s for s in data["skills"] if s["name"] == "snap-audit")
        self.assertEqual(sk["mcps"], ["m1"])
        self.assertIn("SKILL.md", sk["files"])

        code, files = self.call("GET", "/api/skills/snap-audit/files")
        self.assertEqual(code, 200)
        self.assertEqual(files["files"], ["SKILL.md"])
        code, md = self.call("GET", "/api/skills/snap-audit/files/SKILL.md")
        self.assertEqual(code, 200)
        self.assertIn("Snapshot audit helper", md["content"])

        code, res = self.call("PUT", "/api/skills/snap-audit/files/scripts/poc.py", {"content": "print('ok')\n"})
        self.assertEqual(code, 200, res)
        self.assertEqual(self.call("GET", "/api/skills/snap-audit/files/scripts/poc.py")[1]["content"], "print('ok')\n")
        self.assertEqual(self.call("GET", "/api/skills/snap-audit/files")[1]["files"], ["SKILL.md", "scripts/poc.py"])

        # Traversal / bad paths
        bad_paths = [
            "/api/skills/snap-audit/files/" + urllib.parse.quote("../escape.py", safe="/"),
            "/api/skills/snap-audit/files/" + urllib.parse.quote("/etc/passwd", safe="/"),
            "/api/skills/snap-audit/files/%2e%2e/escape.py",
        ]
        for p in bad_paths:
            self.assertIn(self.call("PUT", p, {"content": "x"})[0], (400, 404), p)
            self.assertIn(self.call("GET", p)[0], (400, 404), p)
        self.assertFalse((self.skills_root / "escape.py").exists())

        # Meta update
        code, res = self.call("PUT", "/api/skills/snap-audit/meta", {"description": "Updated desc", "mcps": ["m2", "m3"]})
        self.assertEqual(code, 200, res)
        sk = next(s for s in self.call("GET", "/api/skills")[1]["skills"] if s["name"] == "snap-audit")
        self.assertEqual(sk["description"], "Updated desc")
        self.assertEqual(sk["mcps"], ["m2", "m3"])
        self.assertIn("1. recon", self.call("GET", "/api/skills/snap-audit/files/SKILL.md")[1]["content"])

        # SKILL.md cannot be deleted alone; files/skills delete work
        self.assertEqual(self.call("DELETE", "/api/skills/snap-audit/files/SKILL.md")[0], 400)
        self.assertEqual(self.call("DELETE", "/api/skills/snap-audit/files/scripts/poc.py")[0], 200)
        self.assertEqual(self.call("GET", "/api/skills/snap-audit/files/scripts/poc.py")[0], 404)
        self.assertEqual(self.call("DELETE", "/api/skills/snap-audit")[0], 200)
        self.assertNotIn("snap-audit", [s["name"] for s in self.call("GET", "/api/skills")[1]["skills"]])
        self.assertEqual(self.call("DELETE", "/api/skills/snap-audit")[0], 404)

        audit = self.call("GET", "/api/capabilities/audit?limit=20")[1]["events"]
        actions = [(e["kind"], e["target"], e["action"]) for e in audit]
        self.assertIn(("skill", "snap-audit", "create"), actions)
        self.assertIn(("skill", "snap-audit", "write_file"), actions)
        self.assertIn(("skill", "snap-audit", "meta"), actions)
        self.assertIn(("skill", "snap-audit", "delete"), actions)


if __name__ == "__main__":
    unittest.main()
