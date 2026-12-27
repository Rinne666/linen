from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from agentloop.harness import unwrap_untrusted_output
from agentloop.runtime import AgentLoopRunner, RunConfig
from agentloop.source import FrozenSource

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


def _reply(calls):
    return {
        "content": "", "tool_calls": calls,
        "usage": {"prompt": 10, "completion": 5, "total": 15}, "finish_reason": "tool_calls" if calls else "stop",
    }


class LoopResilienceTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.target = self.tmp / "src"
        self.target.mkdir()
        (self.target / "app.py").write_text("\n".join(f"line_{i} = {i}" for i in range(1, 301)), encoding="utf-8")

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_live_llm_slice_flood_guard_and_per_call_line_cap(self):
        seen_bodies = []

        class FloodBackend:
            model = "fake-live"
            name = "openai"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                names = {t["name"] for t in tools}
                tool_msgs = [m for m in messages if m.get("role") == "tool"]
                if "spawn_subagent" in names:  # root Lead
                    if not tool_msgs:
                        return _reply([{"id": "sp1", "name": "spawn_subagent", "arguments": {"role": "hunter", "mission": "read flood"}}])
                    return _reply([{"id": "fin", "name": "finish", "arguments": {"summary": "done"}}])
                # hunter
                if not tool_msgs:
                    return _reply([
                        {"id": f"s{i}", "name": "read_code_slice", "arguments": {"file": "app.py", "start_line": 1, "end_line": 250}}
                        for i in range(6)
                    ])
                if not any(m.get("name") == "finish_subagent" for m in tool_msgs):
                    assert len(tool_msgs) == 6, f"protocol requires all 6 tool_call_ids answered, got {len(tool_msgs)}"
                    if not seen_bodies:
                        seen_bodies.extend(json.loads(unwrap_untrusted_output(m["content"])) for m in tool_msgs)
                    return _reply([{"id": "fs", "name": "finish_subagent", "arguments": {"summary": "saw guard"}}])
                return _reply([])

        r = AgentLoopRunner(
            "run_flood", "flood test", self.target, self.tmp / "run_flood",
            backend_name="openai", backend=FloodBackend(), config={"scripted_step_delay_ms": 0},
        )
        report = r.run()

        self.assertTrue(seen_bodies, "expected hunter tool results returned to model")
        results = [{"content": json.dumps(b)} for b in seen_bodies]
        self.assertEqual(len(results), 6)
        ok_results = [r for r in results[:4]]
        blocked = [r for r in results[4:]]
        for r in ok_results:
            body = json.loads(r["content"])
            self.assertTrue(body.get("ok"), body)
            self.assertLessEqual(len(body.get("lines") or []), 100, "per-slice line cap must hold for live LLM runs")
        for r in blocked:
            body = json.loads(r["content"])
            self.assertEqual(body.get("error"), "read_batch_too_large")
        self.assertIn(report["status"], ("completed", "completed_with_residuals"))

    def test_spawn_reports_dropped_invalid_tasks_and_invalid_tasks_error(self):
        captured_spawn_results = []

        class SpawnBackend:
            model = "fake-live"
            name = "openai"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                names = {t["name"] for t in tools}
                tool_msgs = [m for m in messages if m.get("role") == "tool"]
                if "spawn_subagents" in names:  # Lead
                    for m in tool_msgs:
                        body = json.loads(unwrap_untrusted_output(m["content"]))
                        if "results" in body or body.get("error") == "invalid_tasks":
                            captured_spawn_results.append(body)
                    if len(tool_msgs) == 0:
                        return _reply([{"id": "b1", "name": "spawn_subagents", "arguments": {"tasks": [
                            {"role": "hunter", "mission": "valid mission 1"},
                            {"role": "superadmin", "mission": "bad role"},
                            {"role": "trace"},
                            "not-a-dict",
                            {"role": "trace", "mission": "valid mission 2"},
                        ]}}])
                    if len(captured_spawn_results) == 1:
                        return _reply([{"id": "b2", "name": "spawn_subagent", "arguments": {"role": "not_a_role", "mission": "x"}}])
                    return _reply([{"id": "fin", "name": "finish", "arguments": {"summary": "done"}}])
                return _reply([{"id": "fs", "name": "finish_subagent", "arguments": {"summary": "child ok"}}])

        r = AgentLoopRunner(
            "run_spawn", "spawn test", self.target, self.tmp / "run_spawn",
            backend_name="openai", backend=SpawnBackend(),
        )
        r.run()

        batch_res = next(x for x in captured_spawn_results if "results" in x)
        self.assertEqual(len(batch_res["results"]), 2)
        self.assertEqual(batch_res["dropped_invalid_tasks"], 3)
        self.assertEqual(len(batch_res["invalid_task_details"]), 3)

        all_invalid = next(x for x in captured_spawn_results if x.get("error") == "invalid_tasks")
        self.assertEqual(all_invalid["dropped_invalid_tasks"], 1)
        self.assertIn("role", all_invalid["detail"])

    def test_budget_defaults_and_lenient_slice_end_line(self):
        cfg = RunConfig()
        self.assertEqual(cfg.timeout_seconds, 1500.0)
        self.assertEqual(cfg.agent_timeout_seconds, 420.0)
        self.assertEqual(cfg.per_api_call_timeout, 180.0)

        src = FrozenSource.build(self.target, self.tmp / "snap")
        res = src.read_slice("app.py", 1, "not-an-int", max_lines=50)
        self.assertTrue(res["ok"])
        self.assertLessEqual(len(res["lines"]), 50)


class BudgetTerminalStateTests(unittest.TestCase):
    """LP5: budget/step exhaustion must never be reported as a completed audit."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.target = self.tmp / "src"
        self.target.mkdir()
        (self.target / "app.py").write_text("value = 1\n", encoding="utf-8")

    def tearDown(self):
        self.tmp_obj.cleanup()

    class _ToolLoopBackend:
        model = "fake-live"

        def __init__(self):
            self.calls = 0

        def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
            self.calls += 1
            if not allow_tools:
                return {"content": "final wrap-up text", "tool_calls": [],
                        "usage": {"prompt": 5, "completion": 5, "total": 10}, "finish_reason": "stop"}
            return {"content": "", "tool_calls": [{"id": f"c{self.calls}", "name": "list_files", "arguments": {"pattern": "*.py"}}],
                    "usage": {"prompt": 50, "completion": 50, "total": 100}, "finish_reason": "tool_calls"}

    def test_token_budget_exhaustion_is_incomplete_not_completed(self):
        backend = self._ToolLoopBackend()
        r = AgentLoopRunner(
            "run_tok", "token budget test", self.target, self.tmp / "run_tok",
            backend_name="openai", backend=backend, config={"scripted_step_delay_ms": 0, "max_tokens_total": 10},
        )
        report = r.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["stop_reason"], "token_budget_reached")
        self.assertNotEqual(report["status"], "completed")
        self.assertIn("budget_exhausted", report["metrics"]["agents_by_state"])

    def test_step_budget_exhaustion_is_incomplete_with_step_reason(self):
        backend = self._ToolLoopBackend()
        r = AgentLoopRunner(
            "run_steps", "step budget test", self.target, self.tmp / "run_steps",
            backend_name="openai", backend=backend,
            config={"scripted_step_delay_ms": 0, "max_steps_lead": 2, "max_tokens_total": 0},
        )
        report = r.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["stop_reason"], "step_budget_exhausted")
        self.assertIn("budget_exhausted", report["metrics"]["agents_by_state"])
        # Step budget is a hard cap: 2 tool steps + 1 forced no-tools wrap-up call.
        self.assertEqual(backend.calls, 3)


if __name__ == "__main__":
    unittest.main()
