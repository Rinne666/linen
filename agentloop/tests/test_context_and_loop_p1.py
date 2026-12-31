"""CC1 context budget trimming, LP2 repeated-call guard and MA1 candidate dedupe."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from agentloop.context import estimate_tokens, trim_messages_for_budget
from agentloop.harness import unwrap_untrusted_output
from agentloop.runtime import AgentLoopRunner
from agentloop.sandbox.artifacts import ArtifactStore
from tests.scripted_backend import ScriptedBackend

REPO = Path(__file__).resolve().parents[2]
SAMPLE_TARGET = REPO / "agentloop" / "examples" / "sample_target"


def _cite_at_19_20():
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": 19, "line_end": 20, "code": "\n".join(lines[18:20])}


def _msgs(n_turns: int, tool_chars: int = 2400):
    msgs = [
        {"role": "system", "content": "S" * 40},
        {"role": "user", "content": "U" * 200},
    ]
    for i in range(n_turns):
        msgs.append({
            "role": "assistant", "content": "",
            "tool_calls": [{"id": f"c{i}", "type": "function",
                            "function": {"name": "read_code_slice", "arguments": json.dumps({"start": i})}}],
        })
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "name": "read_code_slice",
                     "content": f"<turn {i}>" + ("A" * tool_chars)})
    return msgs


class ContextBudgetUnitTests(unittest.TestCase):
    def test_under_budget_is_noop(self):
        msgs = _msgs(2, 100)
        out, stats = trim_messages_for_budget(msgs, 100000)
        self.assertIs(out, msgs)
        self.assertEqual(stats["archived_tool_results"], 0)
        self.assertEqual(stats["tokens_after"], stats["tokens_before"])

    def test_archives_old_tool_results_and_keeps_recent_turns_and_head(self):
        msgs = _msgs(5, 2400)
        spilled: list[bytes] = []

        def spill(raw: bytes) -> str:
            spilled.append(raw)
            import hashlib
            return hashlib.sha256(raw).hexdigest()

        budget = 1500
        out, stats = trim_messages_for_budget(msgs, budget, spill=spill, keep_recent_tool_turns=2)
        self.assertEqual(out[0], msgs[0])
        self.assertEqual(out[1], msgs[1])
        # Recent 2 turns untouched
        for idx in (-4, -3, -2, -1):
            self.assertEqual(out[idx]["content"], msgs[idx]["content"])
        # Oldest tool results archived with valid sha and spill bytes
        archived = [m for m in out if m.get("role") == "tool" and m["content"].startswith("[archived tool result:")]
        self.assertGreaterEqual(len(archived), 1)
        self.assertGreaterEqual(stats["archived_tool_results"], 1)
        for m in archived:
            self.assertIn("sha256=", m["content"])
            self.assertNotIn("A" * 100, m["content"])
        self.assertTrue(spilled)
        self.assertLessEqual(stats["tokens_after"], stats["tokens_before"])
        # Assistant tool_calls stay intact and every tool_call has its tool reply
        for i, m in enumerate(out):
            if m.get("role") == "assistant":
                ids = [tc["id"] for tc in m.get("tool_calls") or []]
                replies = []
                j = i + 1
                while j < len(out) and out[j].get("role") == "tool":
                    replies.append(out[j]["tool_call_id"])
                    j += 1
                self.assertEqual(ids, replies)

    def test_drops_old_groups_when_budget_is_tiny_and_keeps_recent_tail(self):
        msgs = _msgs(6, 2400)
        out, stats = trim_messages_for_budget(msgs, 400, spill=None, keep_recent_tool_turns=1)
        self.assertEqual(out[0], msgs[0])
        self.assertEqual(out[1], msgs[1])
        # Last turn is still present verbatim
        self.assertEqual(out[-2]["role"], "assistant")
        self.assertEqual(out[-1]["content"], msgs[-1]["content"])
        self.assertGreaterEqual(stats["dropped_turn_groups"], 1)
        self.assertLess(stats["tokens_after"], stats["tokens_before"])
        # No orphan tool replies
        for i, m in enumerate(out):
            if m.get("role") == "tool":
                self.assertGreater(i, 0)
                self.assertEqual(out[i - 1]["role"], "assistant")


class ContextBudgetRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.target = self.tmp / "src"
        self.target.mkdir()
        (self.target / "big.py").write_text(
            "\n".join(f"line_{i} = '{'x' * 60}'" for i in range(1, 241)) + "\n", encoding="utf-8")

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_long_loop_archives_old_tool_results_and_bounds_prompt(self):
        class FlushBackend:
            model = "fake"

            def __init__(self):
                self.calls = 0
                self.saw_archived = False
                self.max_est = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                txt = json.dumps(messages, ensure_ascii=False)
                if "[archived tool result:" in txt:
                    self.saw_archived = True
                self.max_est = max(self.max_est, estimate_tokens(messages))
                if not allow_tools:
                    return {"content": "wrapped", "tool_calls": [], "usage": {"total": 10}, "finish_reason": "stop"}
                if self.calls <= 4:
                    n = self.calls
                    return {
                        "content": "", "usage": {"prompt": 40, "completion": 10, "total": 50}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": f"c{n}", "name": "read_code_slice",
                                        "arguments": {"file": "big.py", "start_line": (n - 1) * 30 + 1, "end_line": (n - 1) * 30 + 30}}],
                    }
                return {"content": "", "usage": {"total": 20}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": "fin", "name": "finish", "arguments": {"summary": "done reading"}}]}

        backend = FlushBackend()
        r = AgentLoopRunner(
            "run_ctx", "context budget test", self.target, self.tmp / "run_ctx",
            backend_name="openai", backend=backend,
            config={"agent_context_token_budget": 2400,
                    "context_keep_recent_tool_turns": 1, "max_steps_lead": 10,
                    "require_phase_obligations": False},
        )
        report = r.run()
        self.assertTrue(backend.saw_archived, "expected older tool results to be archived under a tight budget")
        self.assertLessEqual(backend.max_est, 2600, f"prompt grew unbounded: {backend.max_est} tokens")
        self.assertIn(report["status"], ("completed", "completed_with_residuals"))
        # Spilled artifact exists in the run artifact store
        store_dir = self.tmp / "run_ctx" / "artifacts"
        artifacts = [p for p in Path(store_dir).glob("*") if p.is_file() and len(p.name) == 64]
        self.assertTrue(artifacts)
        one = ArtifactStore(store_dir).get_bytes(artifacts[0].name)
        self.assertGreater(len(one), 100)


class RepeatedToolCallGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.target = self.tmp / "src"
        self.target.mkdir()
        (self.target / "app.py").write_text("x = 1\n", encoding="utf-8")

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_third_step_identical_tool_call_is_blocked_and_run_is_incomplete(self):
        class StuckBackend:
            model = "fake"

            def __init__(self):
                self.calls = 0
                self.tool_error_texts: list[str] = []

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                for m in messages:
                    if m.get("role") == "tool":
                        try:
                            body = unwrap_untrusted_output(m["content"])
                        except Exception:
                            body = m["content"]
                        if "repeated_tool_call" in body:
                            self.tool_error_texts.append(body)
                if not allow_tools:
                    return {"content": "stop", "tool_calls": [], "usage": {"total": 5}, "finish_reason": "stop"}
                return {"content": "", "usage": {"total": 5}, "finish_reason": "tool_calls",
                        "tool_calls": [{"id": f"c{self.calls}", "name": "list_files", "arguments": {"pattern": "*.py"}}]}

        backend = StuckBackend()
        r = AgentLoopRunner(
            "run_rep", "repeat guard test", self.target, self.tmp / "run_rep",
            backend_name="openai", backend=backend,
            config={"max_steps_lead": 4, "max_tokens_total": 0},
        )
        report = r.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["stop_reason"], "step_budget_exhausted")
        self.assertTrue(backend.tool_error_texts, "third identical call should have been blocked with repeated_tool_call")
        # Steps 1,2 executed (allowed), steps 3,4 blocked by the repeat guard.
        self.assertIn("budget_exhausted", report["metrics"]["agents_by_state"])


class CandidateDedupeTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.r = AgentLoopRunner(
            "run_dedupe", "dedupe test", SAMPLE_TARGET, self.tmp / "run_dedupe",
            backend_name="scripted", backend=ScriptedBackend(), config={},
        )
        self.r.prepare()
        self.addCleanup(self.r.store.close)
        lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
        self.line13 = {"file": "app.py", "line_start": 13, "line_end": 13, "code": lines[12]}
        self.range13_14 = {"file": "app.py", "line_start": 13, "line_end": 14, "code": "\n".join(lines[12:14])}
        self.other = {"file": "app.py", "line_start": 23, "line_end": 25, "code": "\n".join(lines[22:25])}

    def tearDown(self):
        self.tmp_obj.cleanup()

    def _add(self, agent_id, title, cites, cwe="CWE-89"):
        node, created = self.r.store.add_fact(
            self.r.run_id, agent_id, "candidate", title, "detail", cites, {"cwe": cwe},
        )
        return node["id"], created

    def test_overlapping_citations_same_cwe_dedupe_to_existing_fact(self):
        a, created_a = self._add("ag_h1", "SQLi in get_order", [self.range13_14])
        self.assertTrue(created_a)
        b, created_b = self._add("ag_h2", "SQL injection via get_order order_id", [self.line13])
        self.assertFalse(created_b)
        self.assertEqual(a, b)
        cands = [n for n in self.r.store.list_nodes(self.r.run_id, "fact") if n.get("fact_type") == "candidate"]
        self.assertEqual(len(cands), 1)
        evs = [e for e in self.r.store.events_since(self.r.run_id, 0) if e["type"] == "candidate.deduplicated"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["payload"]["duplicate_of"], a)

    def test_different_cwe_or_disjoint_evidence_stays_distinct(self):
        a, _ = self._add("ag_h1", "SQLi", [self.range13_14], cwe="CWE-89")
        # Same lines but unrelated class/title and partial overlap: kept distinct.
        partial = {"file": "app.py", "line_start": 14, "line_end": 15, "code": "x"}
        b, created_b = self._add("ag_h2", "Info leak", [partial], cwe="CWE-200")
        self.assertTrue(created_b)
        c, created_c = self._add("ag_h3", "Command injection", [self.other], cwe="CWE-89")
        self.assertTrue(created_c)
        self.assertEqual(len({a, b, c}), 3)

    def test_cross_cwe_duplicate_with_similar_title_merges(self):
        a, _ = self._add("ag_h1", "api.case_007 提现检查与扣减未加锁导致 TOCTOU 并发竞争，累计提现可超过初始余额",
                         [self.range13_14], cwe="CWE-367")
        b, created_b = self._add("ag_h2", "case_007 提款余额检查与扣款未加锁，并发请求可超额提取",
                                 [self.range13_14], cwe="CWE-362")
        self.assertFalse(created_b)
        self.assertEqual(a, b)

    def test_shifted_ranges_with_similar_title_merge(self):
        lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
        c1 = {"file": "app.py", "line_start": 13, "line_end": 15, "code": "\n".join(lines[12:15])}
        c2 = {"file": "app.py", "line_start": 14, "line_end": 16, "code": "\n".join(lines[13:16])}
        # Coverage = 2/3 ~= 0.667 (below 0.75) but titles clearly describe the same flaw.
        a, _ = self._add("ag_h1", "case_007 取款检查、授权与扣减未加锁导致并发超额取款（TOCTOU/竞争条件）", [c1], cwe="CWE-362")
        b, created_b = self._add("ag_h2", "case_007 余额检查与扣减未加锁导致并发提现 TOCTOU 超额支出", [c2], cwe="CWE-367")
        self.assertFalse(created_b)
        self.assertEqual(a, b)

    def test_primary_citation_rule_merges_duplicates_with_different_extra_evidence(self):
        # Both cite api.py:13-14 as their first (primary) citation, but add different extras.
        a, _ = self._add("ag_h1", "SQLi primary A", [self.range13_14, self.other], cwe="CWE-89")
        b, created_b = self._add("ag_h2", "SQLi primary B", [self.line13, _cite_at_19_20()], cwe="CWE-89")
        self.assertFalse(created_b)
        self.assertEqual(a, b)

    def test_report_fact_duplicate_returns_existing_id_and_does_not_double_count(self):
        self.r.store.spawn_agent(self.r.run_id, "ag_h1", self.r.lead_agent_id, "hunter", "h1", 1, [])
        self.r.store.spawn_agent(self.r.run_id, "ag_h2", self.r.lead_agent_id, "hunter", "h2", 1, [])
        o1 = self.r._tool_report_fact("ag_h1", "hunter", {
            "fact_type": "candidate", "title": "SQLi A", "detail": "d",
            "citations": [self.range13_14], "severity": "high", "cwe": "CWE-89",
        }, [])
        o2 = self.r._tool_report_fact("ag_h2", "hunter", {
            "fact_type": "candidate", "title": "SQLi B duplicate", "detail": "d",
            "citations": [self.line13], "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(o1["ok"] and o2["ok"])
        self.assertEqual(o1["fact_id"], o2["fact_id"])
        self.assertFalse(o2["created"])
        cands = [n for n in self.r.store.list_nodes(self.r.run_id, "fact") if n.get("fact_type") == "candidate"]
        self.assertEqual(len(cands), 1)


if __name__ == "__main__":
    unittest.main()
