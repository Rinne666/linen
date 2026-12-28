"""OR3 dispatch dedupe, OR5 API-call backpressure and LP4 structured tool errors."""
from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import time
import unittest

from agentloop.runtime import AgentLoopRunner
from tests.scripted_backend import ScriptedBackend

REPO = Path(__file__).resolve().parents[2]
SAMPLE_TARGET = REPO / "agentloop" / "examples" / "sample_target"


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def make_runner(self, run_id: str, backend=None, **cfg):
        r = AgentLoopRunner(
            run_id, "ops p1 test", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="scripted" if backend is None else "openai",
            backend=backend or ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def _stub_loop(self, r: AgentLoopRunner):
        def fake(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} stub")
            return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                    "summary": f"{role} stub", "fact_ids": [], "suggested_followups": []}
        r._run_agent_loop = fake  # type: ignore[method-assign]


class DispatchDedupeTests(_Case):
    def test_identical_task_is_not_dispatched_twice(self):
        r = self.make_runner("run_or3", max_depth=2, max_agents=12)
        self._stub_loop(r)
        args = {"tasks": [{"role": "hunter", "mission": "audit auth.py deeply"}]}
        first = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", args, [])
        self.assertTrue(first["ok"], first)
        self.assertEqual(len(first["results"]), 1)
        aid = first["results"][0]["agent_id"]
        n_agents = r.store.count_agents(r.run_id)

        second = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", args, [])
        self.assertTrue(second["ok"], second)
        self.assertEqual(second.get("spawned"), 0)
        dup = second["results"][0]
        self.assertTrue(dup.get("deduplicated"))
        self.assertEqual(dup["agent_id"], aid)
        self.assertEqual(r.store.count_agents(r.run_id), n_agents)

        # Mixed call: duplicate suppressed, new task still runs
        mixed = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", {
            "tasks": [
                {"role": "hunter", "mission": "  AUDIT   auth.py   deeply "},  # normalized duplicate
                {"role": "hunter", "mission": "audit db.py"},
            ],
        }, [])
        self.assertTrue(mixed["ok"], mixed)
        self.assertEqual(mixed.get("spawned"), 1)
        roles_states = [(x.get("deduplicated", False), x["agent_id"]) for x in mixed["results"]]
        self.assertIn((True, aid), roles_states)
        self.assertEqual(r.store.count_agents(r.run_id), n_agents + 1)

    def test_single_spawn_subagent_duplicate_returns_existing_handle(self):
        r = self.make_runner("run_or3b", max_depth=2, max_agents=12)
        self._stub_loop(r)
        args = {"role": "recon", "mission": "map repository entry points"}
        a = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", args, [])
        b = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", args, [])
        self.assertEqual(a["agent_id"], b.get("duplicate_of"))
        self.assertTrue(b.get("deduplicated"))


class ApiBackpressureTests(_Case):
    def test_semaphore_caps_in_flight_model_calls(self):
        class SlowBackend:
            model = "fake"

            def __init__(self):
                self.active = 0
                self.max_active = 0
                self.lock = threading.Lock()

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                with self.lock:
                    self.active += 1
                    self.max_active = max(self.max_active, self.active)
                time.sleep(0.05)
                with self.lock:
                    self.active -= 1
                return {"content": "ok", "tool_calls": [], "usage": {"total": 1}, "finish_reason": "stop"}

        backend = SlowBackend()
        r = self.make_runner("run_or5", backend=backend, max_concurrent_api_calls=1)
        threads = [threading.Thread(target=lambda: r._chat([{"role": "user", "content": "x"}], [], timeout=5))
                   for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
            self.assertFalse(t.is_alive())
        self.assertEqual(backend.max_active, 1)

        backend2 = SlowBackend()
        r2 = self.make_runner("run_or5b", backend=backend2, max_concurrent_api_calls=2)
        threads = [threading.Thread(target=lambda: r2._chat([{"role": "user", "content": "x"}], [], timeout=5))
                   for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        self.assertLessEqual(backend2.max_active, 2)
        self.assertGreaterEqual(backend2.max_active, 1)


class ToolErrorContractTests(_Case):
    def test_unknown_tool_returns_non_retryable_hint(self):
        r = self.make_runner("run_lp4")
        res = r._exec_tool(r.lead_agent_id, "lead", 0, True, "totally_unknown_tool", {}, [])
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "unknown_tool")
        self.assertFalse(res["retryable"])
        self.assertIn("hint", res)


if __name__ == "__main__":
    unittest.main()
