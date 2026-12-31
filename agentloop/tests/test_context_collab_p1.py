"""P1 batch: CC3/CC4/CC5/CC6 + MA2/MA4 + review-slot quotas.

Offline tests with fake backends and the shipped sample target (no network, no Docker).
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from agentloop.backends import AnthropicBackend, OpenAIBackend
from agentloop.context import build_context_pack, estimate_tokens
from agentloop.runtime import AgentLoopRunner
from agentloop.source import FrozenSource, SourceAccessError
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _app_cite(start: int = 13, end: int = 14) -> dict:
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": start, "line_end": end, "code": "\n".join(lines[start - 1:end])}


def _tc(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "name": name, "arguments": arguments}


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def make_runner(self, run_id: str, target: Path = SAMPLE_TARGET, backend=None, **cfg):
        cfg.setdefault("require_phase_obligations", False)
        r = AgentLoopRunner(
            run_id, "p1 context collab test", target, self.tmp / run_id,
            backend_name="fake" if backend is not None else "scripted",
            backend=backend or ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def stub_loop(self, r: AgentLoopRunner):
        def fake(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} stub")
            return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                    "summary": f"{role} stub", "fact_ids": [], "suggested_followups": []}
        r._run_agent_loop = fake  # type: ignore[method-assign]


class ReviewSlotQuotaTests(_Case):
    def test_reviewers_leave_a_slot_for_reproducer_and_attempts_are_capped(self):
        r = self.make_runner("run_rq", max_depth=2, max_agents=9)
        self.stub_loop(r)
        self.assertEqual(r._effective_review_reserve(), 2)
        self.assertEqual(r._effective_reproducer_reserve(), 1)
        tasks = [{"role": "hunter", "mission": f"hunt area {i}"} for i in range(6)]
        res = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", {"tasks": tasks}, [])
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(res["results"]), 6)
        self.assertEqual(r.store.count_agents(r.run_id), 7)
        hunter_id = res["results"][0]["agent_id"]
        node, created = r.store.add_fact(
            r.run_id, hunter_id, "candidate", "Reserve reproducer candidate", "detail",
            [_app_cite()], {"severity": "high", "cwe": "CWE-89"},
        )
        self.assertTrue(created)
        cid = node["id"]
        wave1 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "candidate_review"}, [])
        self.assertTrue(wave1["ok"], wave1)
        self.assertEqual(len(wave1.get("results") or []), 1, wave1)
        self.assertEqual(r.store.count_agents(r.run_id), 8)
        # Last free slot is reserved for reproducer: reviewer spawn is refused, not silently eating it.
        wave2 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", {
            "tasks": [{"role": "verifier", "mission": "independent re-review of candidate", "context_fact_ids": [cid]}],
        }, [])
        self.assertFalse(wave2["ok"], wave2)
        self.assertEqual(wave2["error"], "reproducer_slots_reserved", wave2)
        self.assertEqual(r.store.count_agents(r.run_id), 8)
        rp = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", {
            "role": "reproducer", "mission": "verify candidate", "context_fact_ids": [cid],
        }, [])
        self.assertTrue(rp["ok"], rp)
        self.assertEqual(rp["role"], "reproducer")
        self.assertEqual(r.store.count_agents(r.run_id), 9)

    def test_review_attempts_per_gate_are_capped(self):
        r = self.make_runner("run_cap", max_depth=2, max_agents=12, max_review_attempts_per_gate=1)
        self.stub_loop(r)
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "h", 1, [])
        node, _ = r.store.add_fact(
            r.run_id, "ag_h", "candidate", "Cap attempts candidate", "detail",
            [_app_cite()], {"severity": "high", "cwe": "CWE-89"},
        )
        cid = node["id"]
        first = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "candidate_review"}, [])
        self.assertTrue(first["ok"], first)
        self.assertEqual(len(first.get("results") or []), 1, first)
        n_after_first = r.store.count_agents(r.run_id)
        second = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "candidate_review"}, [])
        self.assertTrue(second["ok"], second)
        self.assertEqual(second.get("spawned", 0), 0)
        self.assertEqual(second.get("exhausted_candidates"), [cid])
        self.assertEqual(r.store.count_agents(r.run_id), n_after_first)


class ContextPackTests(_Case):
    def test_pack_bounds_tokens_and_never_drops_locators(self):
        long_code = "x" * 4000
        nodes = [{
            "id": "f_cand1", "fact_type": "candidate", "title": "T" * 300,
            "detail": "D" * 6000, "meta": {"severity": "high", "cwe": "CWE-89"},
            "citations": [
                {"file": "app.py", "line_start": 13, "line_end": 14, "code": long_code},
                {"file": "auth.py", "line_start": 5, "line_end": 6, "code": long_code},
            ],
            "verdict_summary": "candidate_review:supported",
        }, {
            "id": "f_cand2", "fact_type": "candidate", "title": "second",
            "detail": "second detail " * 200, "meta": {},
            "citations": [{"file": "db.py", "line_start": 1, "line_end": 2, "code": long_code}],
        }]
        pack, stats = build_context_pack(nodes, role="hunter", token_budget=600)
        self.assertLessEqual(stats["tokens"], 600 + 40, stats)
        self.assertTrue(stats["within_budget"], stats)
        self.assertGreaterEqual(stats["claim_truncated"], 1)
        for item in pack:
            self.assertTrue(item["fact_id"])
            for c in item["citations"]:
                self.assertIsInstance(c["file"], str)
                self.assertIsInstance(c["line_start"], int)
                self.assertIsInstance(c["line_end"], int)
        original_locs = {n["id"]: [(c["file"], c["line_start"], c["line_end"]) for c in n["citations"]] for n in nodes}
        for item in pack:
            got = [(c["file"], c["line_start"], c["line_end"]) for c in item["citations"]]
            self.assertEqual(got, original_locs[item["fact_id"]])

    def test_spawn_context_prompt_uses_bounded_context_pack(self):
        calls = []

        class CaptureBackend:
            model = "cap"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                calls.append(json.loads(json.dumps(messages)))
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "done"})],
                        "usage": {"prompt": 10, "completion": 5, "total": 15}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_pack", backend=CaptureBackend(), context_pack_token_budget=260)
        node, _ = r.store.add_fact(
            r.run_id, r.lead_agent_id, "observation", "Big observation", "detail " * 900,
            [_app_cite(13, 14), _app_cite(19, 20)], {"severity": "high", "cwe": "CWE-89"},
        )
        out = r._run_agent_loop(
            r.lead_agent_id, "lead", "use context", 0, None, [node["id"]], True,
        )
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(calls), 1)
        user_prompt = next(m["content"] for m in calls[0] if m["role"] == "user")
        raw = user_prompt.split("CONTEXT_FACTS_JSON:\n", 1)[1].splitlines()[0]
        pack = json.loads(raw)
        self.assertEqual(len(pack), 1)
        item = pack[0]
        for key in ("fact_id", "type", "title", "claim", "severity", "cwe", "verdict_summary", "citations", "open_question"):
            self.assertIn(key, item)
        self.assertEqual(item["type"], "observation")
        self.assertEqual(item["cwe"], "CWE-89")
        self.assertEqual(
            [(c["file"], c["line_start"], c["line_end"]) for c in item["citations"]],
            [("app.py", 13, 14), ("app.py", 19, 20)],
        )
        self.assertLess(len(raw), 4000)
        self.assertTrue(raw.startswith('[{"fact_id":"'), raw[:40])  # compact JSON separators


class PrefixCacheAndMetricsTests(_Case):
    def test_cached_usage_is_parsed_by_both_backends(self):
        with mock.patch("agentloop.backends._http_json", return_value={
            "choices": [{"message": {"content": "hi", "tool_calls": []}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
                      "prompt_tokens_details": {"cached_tokens": 64}},
        }):
            out = OpenAIBackend(base_url="http://127.0.0.1:1/v1", api_key="k", model="m").chat(
                [{"role": "user", "content": "x"}], [], timeout=5)
        self.assertEqual(out["usage"]["cached"], 64)
        with mock.patch("agentloop.backends._http_json", return_value={
            "content": [{"type": "text", "text": "hi"}],
            "usage": {"input_tokens": 200, "output_tokens": 7, "cache_read_input_tokens": 150},
            "stop_reason": "end_turn",
        }):
            out2 = AnthropicBackend(api_key="k", model="m").chat(
                [{"role": "user", "content": "x"}], [], timeout=5)
        self.assertEqual(out2["usage"]["cached"], 150)

    def test_prefix_is_stable_and_cached_tokens_reach_report(self):
        calls = []
        usage_seq = [
            {"prompt": 100, "completion": 10, "total": 110, "cached": 40},
            {"prompt": 120, "completion": 10, "total": 130, "cached": 60},
        ]

        class PrefixBackend:
            model = "prefix"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                idx = len(calls)
                calls.append((json.loads(json.dumps(messages)),
                              [t["name"] for t in tools]))
                if idx == 0:
                    return {"content": "", "tool_calls": [_tc("r1", "read_code_slice",
                                                              {"file": "app.py", "start_line": 1, "end_line": 5})],
                            "usage": usage_seq[0], "finish_reason": "tool_calls"}
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": usage_seq[1], "finish_reason": "tool_calls"}

        r = self.make_runner("run_prefix", backend=PrefixBackend())
        report = r.run()
        self.assertEqual(len(calls), 2)
        sys0 = next(m["content"] for m in calls[0][0] if m["role"] == "system")
        sys1 = next(m["content"] for m in calls[1][0] if m["role"] == "system")
        self.assertEqual(sys0, sys1)
        usr0 = next(m["content"] for m in calls[0][0] if m["role"] == "user")
        usr1 = next(m["content"] for m in calls[1][0] if m["role"] == "user")
        self.assertEqual(usr0, usr1)
        self.assertEqual(calls[0][1], calls[1][1])
        self.assertEqual(report["metrics"]["prompt_cache_hit_tokens"], 100)
        self.assertEqual(report["metrics"]["tokens"]["cached"], 100)
        self.assertAlmostEqual(report["metrics"]["prompt_cache_hit_rate"], 100 / 220, places=3)
        self.assertGreater(report["metrics"]["context"]["context_tokens_peak_by_role"].get("lead", 0), 0)


class ToolOutputSlimmingAndCacheTests(_Case):
    def test_compact_wire_json_and_repeat_read_markers(self):
        tool_msgs_seen = []

        class RepeatReadBackend:
            model = "repeat"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step <= 2:
                    return {"content": "", "tool_calls": [_tc(f"r{self.step}", "read_code_slice",
                                                              {"file": "app.py", "start_line": 1, "end_line": 8})],
                            "usage": {"total": 1}, "finish_reason": "tool_calls"}
                if self.step == 3:
                    # Third identical call is blocked by the LP2 repeat guard.
                    return {"content": "", "tool_calls": [_tc("r3", "read_code_slice",
                                                              {"file": "app.py", "start_line": 1, "end_line": 8})],
                            "usage": {"total": 1}, "finish_reason": "tool_calls"}
                tool_msgs_seen.extend(m for m in messages if m["role"] == "tool")
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_repeat", backend=RepeatReadBackend())
        report = r.run()
        self.assertEqual(report["status"], "completed")
        contents = [m["content"] for m in tool_msgs_seen]
        self.assertGreaterEqual(len(contents), 3)
        from agentloop.harness import unwrap_untrusted_output
        payloads = [json.loads(unwrap_untrusted_output(c)) for c in contents]
        self.assertTrue(payloads[0]["ok"])
        self.assertNotIn("already_read_by_you", payloads[0])
        self.assertTrue(payloads[1].get("already_read_by_you"), payloads[1])
        self.assertTrue(payloads[1].get("cached"), payloads[1])
        self.assertEqual(payloads[2]["error"], "repeated_tool_call")
        self.assertFalse(payloads[2]["retryable"])
        self.assertGreaterEqual(r.source.cache_stats["slice_hits"], 1)
        self.assertEqual(len(r.source.read_slice("app.py", 1, 8)["lines"]), 8)
        # Cached lines still never hide snapshot tampering.
        (r.source.snapshot_dir / "app.py").write_text("tampered\n", encoding="utf-8")
        with self.assertRaises(SourceAccessError):
            r.source.read_slice("app.py", 1, 8)

    def test_read_artifact_pagination_and_subgraph_detail_flag(self):
        r = self.make_runner("run_artifact")
        data = "0123456789".encode("utf-8")
        sha = r._artifact_store.put_bytes(data)
        page1 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "read_artifact",
                             {"sha256": sha, "offset": 0, "limit": 4}, [])
        self.assertTrue(page1["ok"], page1)
        self.assertEqual(page1["text"], "0123")
        self.assertTrue(page1["truncated"])
        self.assertEqual(page1["next_offset"], 4)
        page2 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "read_artifact",
                             {"sha256": sha, "offset": 4, "limit": 10}, [])
        self.assertEqual(page2["text"], "456789")
        self.assertFalse(page2["truncated"])
        self.assertNotIn("next_offset", page2)
        bad = r._exec_tool(r.lead_agent_id, "lead", 0, True, "read_artifact", {"sha256": "nope"}, [])
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "artifact_unavailable")
        self.assertFalse(bad["retryable"])

        node, _ = r.store.add_fact(
            r.run_id, r.lead_agent_id, "candidate", "Subgraph detail candidate", "secret detail text",
            [_app_cite()], {"severity": "high"},
        )
        compact = r._exec_tool(r.lead_agent_id, "lead", 0, True, "query_subgraph",
                               {"root_fact_ids": [node["id"]]}, [])
        self.assertTrue(compact["ok"])
        self.assertNotIn("detail", compact["nodes"][0])
        full = r._exec_tool(r.lead_agent_id, "lead", 0, True, "query_subgraph",
                            {"root_fact_ids": [node["id"]], "include_detail": True}, [])
        self.assertEqual(full["nodes"][0]["detail"], "secret detail text")

    def test_grep_and_list_files_cursor_pagination(self):
        target = self.tmp / "target"
        target.mkdir()
        (target / "hits.py").write_text("\n".join(f"needle_{i} = {i}" for i in range(10)) + "\n", encoding="utf-8")
        r = self.make_runner("run_cursor", target=target)
        p1 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "grep_source",
                          {"pattern": "needle_", "max_results": 3}, [])
        self.assertTrue(p1["ok"], p1)
        self.assertEqual(len(p1["hits"]), 3)
        self.assertEqual([h["line"] for h in p1["hits"]], [1, 2, 3])
        self.assertEqual(p1["next_cursor"], 3)
        p2 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "grep_source",
                          {"pattern": "needle_", "max_results": 3, "cursor": p1["next_cursor"]}, [])
        self.assertEqual([h["line"] for h in p2["hits"]], [4, 5, 6])
        self.assertEqual(p2["next_cursor"], 6)
        p3 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "grep_source",
                          {"pattern": "needle_", "max_results": 10, "cursor": p2["next_cursor"]}, [])
        self.assertEqual([h["line"] for h in p3["hits"]], [7, 8, 9, 10])
        self.assertNotIn("next_cursor", p3)
        self.assertFalse(p3["truncated"])
        self.assertGreaterEqual(r.source.cache_stats["grep_hits"], 0)

        # list_files cursor pagination beyond the 400-file first page.
        big = self.tmp / "many"
        big.mkdir()
        for i in range(405):
            (big / f"f{i:03d}.txt").write_text("x\n", encoding="utf-8")
        r2 = self.make_runner("run_files", target=big)
        f1 = r2._exec_tool(r2.lead_agent_id, "lead", 0, True, "list_files", {}, [])
        self.assertEqual(f1["count"], 405)
        self.assertEqual(len(f1["files"]), 400)
        self.assertEqual(f1["next_cursor"], 400)
        f2 = r2._exec_tool(r2.lead_agent_id, "lead", 0, True, "list_files",
                           {"cursor": f1["next_cursor"]}, [])
        self.assertEqual(len(f2["files"]), 5)
        self.assertNotIn("next_cursor", f2)
        self.assertEqual(f1["files"] + f2["files"], r2.source.list_files("*"))


class CompressionTelemetryTests(_Case):
    def test_long_loop_records_context_telemetry_in_report(self):
        target = self.tmp / "bigtarget"
        target.mkdir()
        (target / "big.py").write_text(
            "\n".join(f"value_{i} = 'some padding text for context budget {i}'" for i in range(200)) + "\n",
            encoding="utf-8",
        )

        class ManyReadsBackend:
            model = "reads"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step <= 4:
                    start = (self.step - 1) * 50 + 1
                    return {"content": "", "tool_calls": [_tc(f"r{self.step}", "read_code_slice",
                                                              {"file": "big.py", "start_line": start, "end_line": start + 49})],
                            "usage": {"total": 1}, "finish_reason": "tool_calls"}
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_tel", target=target, backend=ManyReadsBackend(),
                             agent_context_token_budget=1000, context_keep_recent_tool_turns=1)
        report = r.run()
        self.assertEqual(report["status"], "completed")
        ctx = report["metrics"]["context"]
        self.assertGreaterEqual(ctx["archived_tool_results"], 1, ctx)
        self.assertGreaterEqual(ctx["compactions"], 1, ctx)
        self.assertGreaterEqual(ctx["context_budget_hits"], 1, ctx)
        self.assertGreater(ctx["context_budget_hit_rate"], 0)
        self.assertGreater(ctx["context_tokens_peak_by_role"].get("lead", 0), 0)


if __name__ == "__main__":
    unittest.main()
