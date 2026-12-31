"""P1 batch 3: LP1 state machine, LH1 quotas, LH3 plan/questions, LH5 finalize grace, MA3 arbitration."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from agentloop.gates import evaluate_candidate, obligations_brief, review_obligations
from agentloop.process_view import radial_fact_type
from agentloop.report import build_report
from agentloop.runtime import AgentLoopRunner
from agentloop.statemachine import EVENTS, PHASES, TERMINAL_PHASES, advance
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _cite(start: int = 13, end: int = 14) -> dict:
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

    def make_runner(self, run_id: str, backend=None, **cfg):
        cfg.setdefault("require_phase_obligations", False)
        r = AgentLoopRunner(
            run_id, "long horizon p1 test", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="fake" if backend is not None else "scripted",
            backend=backend or ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def stub_loop(self, r: AgentLoopRunner, record=None):
        def fake(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            if record is not None:
                record.append({"role": role, "mission": mission, "context_fact_ids": list(context_fact_ids)})
            r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} stub")
            return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                    "summary": f"{role} stub", "fact_ids": [], "suggested_followups": []}
        r._run_agent_loop = fake  # type: ignore[method-assign]


class StateMachineTests(_Case):
    def test_transition_table_covers_all_phases_and_events(self):
        for st in PHASES:
            for ev in EVENTS:
                nxt = advance(st, ev)
                self.assertIn(nxt, PHASES, (st, ev, nxt))
                if st in TERMINAL_PHASES:
                    self.assertEqual(nxt, st)
        self.assertEqual(advance("init", "start"), "model_call")
        self.assertEqual(advance("model_call", "compact"), "compact")
        self.assertEqual(advance("compact", "resume"), "model_call")
        self.assertEqual(advance("model_call", "model_ok"), "tool_exec")
        self.assertEqual(advance("model_call", "finish"), "finish_check")
        self.assertEqual(advance("finish_check", "refused"), "model_call")
        self.assertEqual(advance("finish_check", "accepted"), "done")
        self.assertEqual(advance("finish_check", "subagent_done"), "done")
        self.assertEqual(advance("tool_exec", "finish_accepted"), "done")
        self.assertEqual(advance("tool_exec", "subagent_done"), "done")
        self.assertEqual(advance("tool_exec", "tool_ok"), "model_call")
        self.assertEqual(advance("model_call", "error"), "failed")
        self.assertEqual(advance("model_call", "cancel"), "cancelled")
        self.assertEqual(advance("tool_exec", "timeout"), "timeout")
        self.assertEqual(advance("tool_exec", "budget"), "budget_exhausted")
        self.assertEqual(advance("tool_exec", "stall"), "stalled")
        self.assertEqual(advance("done", "budget"), "done")
        with self.assertRaises(ValueError):
            advance("not_a_phase", "start")

    def test_runtime_emits_agent_phase_transitions(self):
        class OneReadBackend:
            model = "phase"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "tool_calls": [_tc("r1", "read_code_slice",
                                                              {"file": "app.py", "start_line": 1, "end_line": 4})],
                            "usage": {"total": 1}, "finish_reason": "tool_calls"}
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_phase", backend=OneReadBackend())
        out = r._run_agent_loop(r.lead_agent_id, "lead", "phase test", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        phases = [
            e["payload"]["phase"] for e in r.store.events_since(r.run_id)
            if e["type"] == "agent.phase"
        ]
        self.assertEqual(phases, ["model_call", "tool_exec", "model_call", "tool_exec", "done"])


class RoleQuotaTests(_Case):
    def test_role_token_quota_hard_cap_marks_budget_exhausted(self):
        class SpendBackend:
            model = "spend"

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                return {"content": "", "tool_calls": [_tc("r1", "read_code_slice",
                                                          {"file": "app.py", "start_line": 1, "end_line": 4})],
                        "usage": {"prompt": 15, "completion": 5, "total": 20}, "finish_reason": "tool_calls"}

        # lead default quota = 10% of 100 = 10 tokens; first reply spends 20 -> exhausted at next step.
        r = self.make_runner("run_quota", backend=SpendBackend(), max_tokens_total=100)
        self.assertEqual(r._role_token_limit("lead"), 10)
        report = r.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["stop_reason"], "role_token_quota_exhausted")

    def test_max_agents_by_role_caps_spawns(self):
        r = self.make_runner("run_role_cap", max_depth=2, max_agents=12, max_agents_by_role={"hunter": 2})
        self.stub_loop(r)
        tasks = [{"role": "hunter", "mission": f"hunt x {i}"} for i in range(3)]
        res = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", {"tasks": tasks}, [])
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(res["results"]), 2)
        self.assertEqual(res.get("dropped_by_role_quota"), 1)
        more = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent",
                            {"role": "hunter", "mission": "hunt x more"}, [])
        self.assertFalse(more["ok"])
        self.assertEqual(more["error"], "role_quota_reached")

    def test_tool_results_carry_budget_remaining(self):
        seen = []

        class ProbeBackend:
            model = "budget"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "tool_calls": [_tc("r1", "read_code_slice",
                                                              {"file": "app.py", "start_line": 1, "end_line": 4})],
                            "usage": {"total": 10}, "finish_reason": "tool_calls"}
                tool_msgs = [m for m in messages if m.get("role") == "tool"]
                from agentloop.harness import unwrap_untrusted_output
                seen.append(json.loads(unwrap_untrusted_output(tool_msgs[-1]["content"])))
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_budget", backend=ProbeBackend(), max_tokens_total=1000,
                             role_token_quota={"lead": 0.5})
        out = r._run_agent_loop(r.lead_agent_id, "lead", "budget hint", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(seen), 1)
        br = seen[0]["budget_remaining"]
        self.assertEqual(br["role"], "lead")
        self.assertEqual(br["role_tokens_left"], 490)
        self.assertEqual(br["steps_left"], 24)
        self.assertEqual(br["run_tokens_left"], 990)
        self.assertFalse(br["finalize_window"])


class FinalizeGraceWindowTests(_Case):
    def test_entering_grace_blocks_new_spawns_and_keeps_message_pairing(self):
        captured = []

        class SlowSpawnBackend:
            model = "slow"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    time.sleep(0.35)
                    return {"content": "", "tool_calls": [_tc("s1", "spawn_subagent",
                                                              {"role": "hunter", "mission": "late spawn"})],
                            "usage": {"total": 1}, "finish_reason": "tool_calls"}
                captured.append(json.loads(json.dumps(messages)))
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "graceful stop"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_grace", backend=SlowSpawnBackend(), timeout_seconds=2.0,
                             finalize_grace_seconds=0.2, max_depth=2)
        r._run_deadline = time.monotonic() + 0.55
        out = r._run_agent_loop(r.lead_agent_id, "lead", "grace test", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        events = r.store.events_since(r.run_id)
        steps = [e["payload"] for e in events if e["type"] == "agent.step"]
        self.assertTrue(any(s.get("kind") == "finalize_window" for s in steps), steps)
        tool_turn = next(s for s in steps if s.get("kind") == "tool_turn")
        tool_preview = tool_turn["results"][0]["preview"]
        self.assertIn("finalize_window_active", tool_preview)
        self.assertEqual(r.store.count_agents(r.run_id), 1)  # rejected spawn created no child
        self.assertEqual(len(captured), 1)
        roles = [m.get("role") for m in captured[0]]
        self.assertNotIn("user", roles[roles.index("assistant") + 1:roles.index("tool")])


class PlanAndOpenQuestionTests(_Case):
    def test_plan_and_question_block_finish_until_closed(self):
        r = self.make_runner("run_plan")
        plan = r._exec_tool(r.lead_agent_id, "lead", 0, True, "update_plan", {
            "items": [
                {"id": "p1", "text": "hunt auth.py", "status": "open", "evidence_fact_ids": []},
                {"id": "p2", "text": "verify SQLi", "status": "done", "evidence_fact_ids": []},
            ],
        }, [])
        self.assertTrue(plan["ok"], plan)
        self.assertEqual(plan["open_count"], 1)
        q = r._exec_tool(r.lead_agent_id, "lead", 0, True, "update_question",
                         {"question": "Is ping reachable from HTTP?", "owner": "hunter", "status": "open"}, [])
        self.assertTrue(q["ok"], q)
        qid = q["question_id"]
        refused = r._exec_tool(r.lead_agent_id, "lead", 0, True, "finish", {"summary": "done"}, [])
        self.assertFalse(refused["accepted"])
        self.assertEqual(refused["error"], "open_plan_or_questions_remain")
        self.assertEqual(len(refused["open_plan_items"]), 1)
        self.assertEqual(len(refused["open_questions"]), 1)

        # Non-lead cannot write the ledgers.
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "h", 1, [])
        forbidden = r._exec_tool("ag_h", "hunter", 1, False, "update_plan", {"items": []}, [])
        self.assertEqual(forbidden["error"], "role_forbidden")

        # Close both -> finish accepted.
        r._exec_tool(r.lead_agent_id, "lead", 0, True, "update_plan", {
            "items": [{"id": "p1", "text": "hunt auth.py", "status": "done"}],
        }, [])
        r._exec_tool(r.lead_agent_id, "lead", 0, True, "update_question",
                     {"question_id": qid, "question": "Is ping reachable from HTTP?", "status": "resolved"}, [])
        accepted = r._exec_tool(r.lead_agent_id, "lead", 0, True, "finish", {"summary": "done"}, [])
        self.assertTrue(accepted["accepted"], accepted)

        report = build_report(r.store, r.run_id, "completed", None, "done")
        self.assertEqual(len(report["plan_items"]), 1)
        self.assertEqual(report["plan_items"][0]["status"], "done")
        self.assertEqual(len(report["open_questions"]), 1)
        self.assertEqual(report["open_questions"][0]["status"], "resolved")
        self.assertEqual(report["metrics"]["open_questions_count"], 0)
        self.assertEqual(report["metrics"]["plan_open_items_count"], 0)

    def test_open_ledgers_can_be_disclosed_as_residual_risk(self):
        r = self.make_runner("run_plan_res")
        r._exec_tool(r.lead_agent_id, "lead", 0, True, "update_question",
                     {"question": "unproven upstream", "status": "open"}, [])
        res = r._exec_tool(r.lead_agent_id, "lead", 0, True, "finish",
                           {"summary": "residual", "residual_risk": True}, [])
        self.assertTrue(res["accepted"], res)
        self.assertTrue(res["residual_risk"])

    def test_new_fact_types_map_to_radial_stages(self):
        self.assertEqual(radial_fact_type({"fact_type": "plan"})[0], "coverage_plan")
        self.assertEqual(radial_fact_type({"fact_type": "open_question"})[0], "coverage_gap")


class VerdictConflictArbitrationTests(_Case):
    def _candidate(self, r):
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "hunt sqli", 1, [])
        out = r._tool_report_fact("ag_h", "hunter", {
            "fact_type": "candidate", "title": "SQLi get_order", "detail": "f-string sql",
            "citations": [_cite()], "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(out["ok"], out)
        return out["fact_id"]

    def _verdict(self, r, agent_id, cid, decision, **extra):
        r.store.spawn_agent(r.run_id, agent_id, r.lead_agent_id, "verifier", f"review {agent_id}", 1, [cid])
        args = {
            "fact_type": "verdict", "title": f"verdict {decision}", "detail": f"decision {decision}",
            "citations": [_cite()], "decision": decision, "target_fact_id": cid,
        }
        args.update(extra)
        out = r._tool_report_fact(agent_id, "verifier", args, [])
        return out

    def test_same_gate_contradiction_requires_tiebreak_and_arbitrates_edge(self):
        r = self.make_runner("run_ma3", max_depth=2, max_agents=12)
        cid = self._candidate(r)
        ok1 = self._verdict(r, "ag_v1", cid, "supported")
        self.assertTrue(ok1["ok"], ok1)
        self.assertEqual(r._candidate_st(r.store.get_node(r.run_id, cid)), "pending_record")
        ok2 = self._verdict(r, "ag_v2", cid, "rejected")
        self.assertTrue(ok2["ok"], ok2)
        cand = r.store.get_node(r.run_id, cid)
        facts = r._all_facts()
        self.assertEqual(evaluate_candidate(cand, facts, True), "needs_tiebreak")
        brief = obligations_brief(facts, True)
        self.assertEqual(brief["needs_tiebreak_count"], 1)
        self.assertIn(cid, brief["needs_tiebreak_sample_ids"])
        self.assertEqual(review_obligations(facts, True)["tiebreak"][0]["gate"], "candidate_review")

        # finish is refused while tiebreak is open
        refused = r._exec_tool(r.lead_agent_id, "lead", 0, True, "finish", {"summary": "x"}, [])
        self.assertFalse(refused["accepted"])
        self.assertIn("needs_tiebreak", refused["detail"])

        # spawn_reviewers auto picks tiebreak, passes ONLY the candidate (no old verdict context)
        seen = []
        self.stub_loop(r, seen)
        wave = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
        self.assertTrue(wave["ok"], wave)
        self.assertEqual(wave["gate"], "tiebreak")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["role"], "verifier")
        self.assertEqual(seen[0]["context_fact_ids"], [cid])
        self.assertIn("TIEBREAK_GATE", seen[0]["mission"])
        self.assertIn(ok2["fact_id"], seen[0]["mission"])

        # invalid arbitrates_fact_id rejected
        bad = self._verdict(r, "ag_bad", cid, "supported", arbitrates_fact_id="f_not_exist")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "invalid_arbitrates_fact_id")

        # Independent arbitrator resolves conflict -> pending_record, then record gate confirms.
        ok3 = self._verdict(r, "ag_v3", cid, "supported", arbitrates_fact_id=ok2["fact_id"])
        self.assertTrue(ok3["ok"], ok3)
        facts = r._all_facts()
        self.assertEqual(evaluate_candidate(cand, facts, True), "pending_record")
        edge_types = {e["type"] for e in r.store.list_edges(r.run_id)}
        self.assertIn("arbitrates", edge_types)

        r.store.spawn_agent(r.run_id, "ag_rv", r.lead_agent_id, "record_verifier", "record", 1, [cid])
        rec = r._tool_report_fact("ag_rv", "record_verifier", {
            "fact_type": "verdict", "title": "record supported", "detail": "ok",
            "citations": [_cite()], "decision": "supported", "target_fact_id": cid,
        }, [])
        self.assertTrue(rec["ok"], rec)
        facts = r._all_facts()
        self.assertEqual(evaluate_candidate(cand, facts, True), "confirmed")

        report = build_report(r.store, r.run_id, "completed", None, "ok")
        entry = report["findings"]["confirmed"][0]
        self.assertEqual(len(entry["verdict_history"]), 4)
        self.assertEqual(report["metrics"]["conflicts_arbitrated"], 1)
        self.assertEqual(report["metrics"]["conflicts_unresolved"], 0)
        self.assertEqual(report["findings"]["needs_tiebreak"], [])

    def test_unresolved_tiebreak_shows_in_report_bucket(self):
        r = self.make_runner("run_ma3b", max_depth=2, max_agents=12)
        cid = self._candidate(r)
        self._verdict(r, "ag_v1", cid, "supported")
        self._verdict(r, "ag_v2", cid, "rejected")
        report = build_report(r.store, r.run_id, "completed_with_residuals", "lead_declared_residual_risk", "x")
        self.assertEqual(len(report["findings"]["needs_tiebreak"]), 1)
        self.assertEqual(report["findings"]["confirmed"], [])
        self.assertEqual(report["metrics"]["conflicts_unresolved"], 1)
        self.assertIn("needs_tiebreak", report["markdown"])


if __name__ == "__main__":
    unittest.main()
