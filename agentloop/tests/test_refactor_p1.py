"""P1 batch 8: HR3 hooks, HR4 pure context builder, HR8 invariants, BM5 blind target, BM6 extended suite."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from agentloop.context_builder import build_agent_messages, build_user_prompt
from agentloop.evaluation import load_suite, load_truth, prepare_blind_target
from agentloop.graph import GraphStore
from agentloop.hooks import HookRegistry
from agentloop.runtime import AgentLoopRunner
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _cite(start: int = 13, end: int = 14) -> dict:
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": start, "line_end": end, "code": "\n".join(lines[start - 1:end])}


def _tc(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "name": name, "arguments": arguments}


class ContextBuilderTests(unittest.TestCase):
    def test_pure_prompt_builder_variants(self):
        pack = [{"fact_id": "f1", "type": "candidate", "title": "x"}]
        mem = [{"id": "m1", "provenance": "NOT_EVIDENCE", "text": "hint"}]
        msgs = build_agent_messages(
            role="hunter", mission="find bugs", sys_prompt="SYS", ctx_pack=pack,
            memory_hits=mem, is_root=False, depth=1, max_depth=3,
        )
        self.assertEqual([m["role"] for m in msgs], ["system", "user"])
        self.assertEqual(msgs[0]["content"], "SYS")
        user = msgs[1]["content"]
        self.assertIn("MISSION:\nfind bugs", user)
        self.assertIn("CONTEXT_FACTS_JSON:", user)
        self.assertIn("MEMORY_NOT_EVIDENCE_JSON:", user)
        self.assertIn("depth=1，最大深度 3", user)
        self.assertIn("trace/hunter", user)
        leaf = build_user_prompt(
            mission="m", is_root=False, playbook="PB",
            ctx_pack=None, memory_hits=None, depth=3, max_depth=3, role="hunter", can_nested_spawn=True,
        )
        self.assertIn("一次性叶子执行子代理", leaf)
        root = build_user_prompt(
            mission="m", is_root=True, playbook="PB",
            ctx_pack=None, memory_hits=None, depth=0, max_depth=3, role="lead", can_nested_spawn=True,
        )
        self.assertIn("PB", root)
        self.assertEqual(msgs, build_agent_messages(
            role="hunter", mission="find bugs", sys_prompt="SYS", ctx_pack=pack,
            memory_hits=mem, is_root=False, depth=1, max_depth=3,
        ))


class HookTests(unittest.TestCase):
    def test_pre_tool_hook_can_deny_and_post_hook_observes(self):
        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        tmp = Path(tmp_obj.name)

        class ProbeBackend:
            model = "probe"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                            "tool_calls": [_tc("r1", "read_code_slice", {"file": "app.py", "start_line": 1, "end_line": 3})]}
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "ok"})]}

        hooks = HookRegistry()
        seen = []

        def deny_read(ctx):
            seen.append(("pre", ctx["tool"], ctx["role"]))
            if ctx["tool"] == "read_code_slice":
                return "policy: no reads in this test"
            return None

        hooks.on_before_tool(deny_read)
        hooks.on_after_tool(lambda ctx, res: seen.append(("post", ctx["tool"], bool(res.get("ok")))))
        r = AgentLoopRunner(
            "run_hooks", "hooks test", SAMPLE_TARGET, tmp / "run", backend_name="scripted",
            backend=ProbeBackend(), config={"require_phase_obligations": False}, hooks=hooks,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        self.addCleanup(r.close_memory)
        out = r._run_agent_loop(r.lead_agent_id, "lead", "hooks", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        events = r.store.events_since("run_hooks")
        steps = [e["payload"] for e in events if e["type"] == "agent.step"]
        tool_turn = next(s for s in steps if s.get("kind") == "tool_turn")
        first = json.loads(tool_turn["results"][0]["preview"])
        self.assertFalse(first["ok"])
        self.assertEqual(first["error"], "hook_denied")
        self.assertIn("policy: no reads", first["detail"])
        self.assertTrue(any(s.get("kind") == "hook_denied" for s in steps))
        self.assertEqual(r.store.agent_read_files("run_hooks", r.lead_agent_id), [])
        self.assertIn(("post", "read_code_slice", False), seen)


class InvariantTests(unittest.TestCase):
    def test_events_append_only_and_verdict_requires_candidate(self):
        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        tmp = Path(tmp_obj.name)
        store = GraphStore(tmp / "g.sqlite3")
        self.addCleanup(store.close)
        store.create_run("r", "g", str(SAMPLE_TARGET), str(tmp / "snap"), "d", {}, "scripted", "m", {}, "lead_r")
        with self.assertRaises(sqlite3.DatabaseError):
            store._conn.execute("UPDATE events SET type='x' WHERE seq=1")
        with self.assertRaises(sqlite3.DatabaseError):
            store._conn.execute("DELETE FROM events WHERE seq=1")
        r = AgentLoopRunner("run_inv", "inv", SAMPLE_TARGET, tmp / "run_inv",
                            backend_name="scripted", backend=ScriptedBackend(), config={})
        r.prepare()
        self.addCleanup(r.store.close)
        r.store.spawn_agent("run_inv", "ag_h", r.lead_agent_id, "hunter", "h", 1, [])
        no_cit = r._tool_report_fact("ag_h", "hunter", {
            "fact_type": "observation", "title": "no cites", "detail": "x", "citations": [],
        }, [])
        self.assertFalse(no_cit["ok"])
        self.assertEqual(no_cit["error"], "empty_citations")
        bad_verdict = r._tool_report_fact("ag_h", "hunter", {
            "fact_type": "verdict", "title": "v", "detail": "d", "citations": [_cite()],
            "decision": "supported", "target_fact_id": "f_missing",
        }, [])
        self.assertEqual(bad_verdict["error"], "role_forbidden")


class BenchmarkGuardTests(unittest.TestCase):
    def test_blind_target_excludes_truth_and_suite_has_minimum_cases(self):
        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        src = Path(tmp_obj.name) / "src"
        (src / "evaluator").mkdir(parents=True)
        (src / "evaluator" / "truth.json").write_text("{}", encoding="utf-8")
        (src / "truth.json").write_text("{}", encoding="utf-8")
        (src / "app.py").write_text("x = 1\n", encoding="utf-8")
        blind = prepare_blind_target(src, Path(tmp_obj.name) / "blind")
        self.assertTrue((blind / "app.py").is_file())
        self.assertFalse((blind / "evaluator").exists())
        self.assertFalse((blind / "truth.json").exists())

        suite = load_suite(HERE.parent / "benchmarks" / "micro.json")
        pos = neg = 0
        for t in suite["targets"]:
            truth = load_truth(REPO / t["truth"])
            labels = truth["labels"]
            pos += sum(1 for l in labels if l["vulnerable"])
            neg += sum(1 for l in labels if not l["vulnerable"])
        self.assertGreaterEqual(pos, 12)
        self.assertGreaterEqual(neg, 12)
        ext = load_truth(REPO / "examples" / "benchmark-extended" / "evaluator" / "truth.json")
        self.assertEqual(len(ext["labels"]), 14)
        self.assertEqual(len(ext["expected"]), 7)
        self.assertEqual(len(ext["negative_controls"]), 7)


if __name__ == "__main__":
    unittest.main()
