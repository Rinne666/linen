"""Role dispatch prompt templates: skill-library discovery, rendering, fallback and dispatch wiring."""
from __future__ import annotations

from pathlib import Path
import json
import shutil
import tempfile
import unittest

from agentloop.role_templates import render_role_mission
from agentloop.runtime import AgentLoopRunner
from agentloop.skills_runtime import SkillRuntime
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"
DEFAULT_SKILLS = HERE.parent / "skills"


class RoleTemplateRenderTests(unittest.TestCase):
    def test_default_role_templates_render_for_every_role(self):
        rt = SkillRuntime()
        self.assertIn("role-templates", [e["name"] for e in rt.catalog()])
        for role in ("recon", "hunter", "trace", "verifier", "record_verifier", "critic", "reproducer"):
            res = render_role_mission(
                rt, role=role, mission="MISSION_TOKEN", goal="GOAL_TOKEN",
                target="demo-repo", context_ids=["f_a", "f_b"],
            )
            self.assertEqual(res["source"], "skill:role-templates", role)
            self.assertIn("MISSION_TOKEN", res["text"], role)
            self.assertIn("GOAL_TOKEN", res["text"], role)
            self.assertIn("f_a, f_b", res["text"], role)
            self.assertNotIn("{{", res["text"], role)
            self.assertEqual(res["version"], "1")

    def test_tiebreak_template_is_selected_for_verifier_arbitration(self):
        rt = SkillRuntime()
        normal = render_role_mission(rt, role="verifier", mission="TIEBREAK_GATE f_x", tiebreak=False)
        arb = render_role_mission(rt, role="verifier", mission="TIEBREAK_GATE f_x", tiebreak=True)
        self.assertIn("初核复核员", normal["text"])
        self.assertIn("独立仲裁复核员", arb["text"])
        self.assertNotEqual(normal["file"], arb["file"])

    def test_custom_template_and_invalid_fallbacks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "skills"
            shutil.copytree(DEFAULT_SKILLS / "role-templates", root / "role-templates")
            hunter = root / "role-templates" / "templates" / "hunter.md"
            hunter.write_text("---\nrole: hunter\nversion: 2\n---\nCUSTOM_HUNTER {{mission}} / {{goal}}\n", encoding="utf-8")
            rt = SkillRuntime(root)
            res = render_role_mission(rt, role="hunter", mission="M", goal="G")
            self.assertEqual(res["text"], "CUSTOM_HUNTER M / G")
            self.assertEqual(res["version"], "2")
            # unknown slot -> fallback to raw mission
            hunter.write_text("---\nrole: hunter\nversion: 2\n---\nBROKEN {{mission}} {{unknown_slot}}\n", encoding="utf-8")
            res = render_role_mission(rt, role="hunter", mission="RAW", goal="G")
            self.assertEqual(res["text"], "RAW")
            self.assertEqual(res["source"], "fallback")
            # role mismatch -> fallback
            hunter.write_text("---\nrole: recon\nversion: 2\n---\nMISMATCH {{mission}}\n", encoding="utf-8")
            res = render_role_mission(rt, role="hunter", mission="RAW", goal="G")
            self.assertEqual(res["text"], "RAW")
            self.assertEqual(res["source"], "fallback")

    def test_missing_template_skill_falls_back_to_raw_mission(self):
        with tempfile.TemporaryDirectory() as td:
            rt = SkillRuntime(Path(td) / "no-skills")
            res = render_role_mission(rt, role="hunter", mission="RAW_MISSION", goal="G")
            self.assertEqual(res["text"], "RAW_MISSION")
            self.assertEqual(res["source"], "fallback")


class RoleTemplateDispatchTests(unittest.TestCase):
    def test_spawn_renders_mission_for_child_but_keeps_raw_graph_mission_and_dedupe(self):
        with tempfile.TemporaryDirectory() as td:
            r = AgentLoopRunner(
                "run_rt", "goal token", SAMPLE_TARGET, Path(td) / "run_rt",
                backend_name="scripted", backend=ScriptedBackend(),
                config={"max_depth": 2, "max_agents": 12},
            )
            r.prepare()
            self.addCleanup(r.store.close)
            seen = []

            def fake(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
                seen.append({"role": role, "mission": mission})
                r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} stub")
                return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                        "summary": f"{role} stub", "fact_ids": [], "suggested_followups": []}

            r._run_agent_loop = fake  # type: ignore[method-assign]
            args = {"role": "hunter", "mission": "RAW_MISSION_TOKEN 查 SQL 注入"}
            first = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", args, [])
            self.assertTrue(first["ok"], first)
            self.assertEqual(seen[0]["role"], "hunter")
            self.assertIn("RAW_MISSION_TOKEN 查 SQL 注入", seen[0]["mission"])
            self.assertIn("猎查子代理", seen[0]["mission"])  # rendered from skill template
            node = r.store.get_node(r.run_id, first["agent_id"])
            self.assertEqual(node["mission"], "RAW_MISSION_TOKEN 查 SQL 注入")  # raw kept for dedupe/audit
            # Dedupe still compares the raw mission and suppresses the identical dispatch.
            second = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", args, [])
            self.assertTrue(second.get("deduplicated"), second)
            self.assertEqual(len(seen), 1)


if __name__ == "__main__":
    unittest.main()
