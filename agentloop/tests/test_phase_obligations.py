"""Phase obligations: deterministic recon/critic/final_verify gate + graph nodes + display."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from agentloop.gates import (
    evaluate_candidate,
    phase_obligations,
    phase_obligations_brief,
    review_obligations,
    obligations_brief,
)
from agentloop.graph import GraphStore
from agentloop.process_view import build_process_payload, build_replay_payload, to_radial_fact
from agentloop.runtime import AgentLoopRunner
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"
MODULE = HERE.parent / "agentloop" / "static" / "audit-radial.js"


def _app_cite():
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": 13, "line_end": 14, "code": "\n".join(lines[12:14])}


def _node_models(calls):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node required")
    script = f"""
const api = require({json.dumps(str(MODULE))});
const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(inp.map(([fn, args]) => api[fn](...args))));
"""
    out = subprocess.run(["node", "-e", script], input=json.dumps(calls), capture_output=True, text=True, check=True, timeout=30)
    return json.loads(out.stdout)


class PhaseProjectionTests(unittest.TestCase):
    def test_empty_run_needs_recon_and_critic_and_final_verify_is_vacuously_met(self):
        po = phase_obligations([], True)
        self.assertTrue(po["all_met"] is False)
        self.assertEqual(po["open_phases"], ["recon", "critic"])
        self.assertEqual(po["total_open"], 2)
        self.assertEqual(po["recon"]["status"], "open")
        self.assertEqual(po["critic"]["status"], "open")
        # no confirmed candidates yet -> final verification has nothing to verify
        self.assertEqual(po["final_verify"]["status"], "met")
        self.assertTrue(po["final_verify"]["vacuous"])
        brief = phase_obligations_brief([], True)
        self.assertEqual(brief["open_phases"], ["recon", "critic"])
        self.assertFalse(brief["all_met"])

    def test_recon_and_critic_require_role_owned_deliverables(self):
        base = [
            {"id": "f_o1", "fact_type": "observation", "author_role": "hunter", "seq": 1, "meta": {}},
            {"id": "f_n1", "fact_type": "note", "author_role": "recon", "seq": 2, "meta": {}},
            {"id": "f_cov0", "fact_type": "coverage", "author_role": "verifier", "seq": 3, "meta": {}},
            {"id": "f_cn0", "fact_type": "note", "author_role": "critic", "seq": 4, "meta": {}},
        ]
        po0 = phase_obligations(base, True)
        self.assertEqual(po0["recon"]["status"], "open")   # hunter observation is not recon evidence
        self.assertEqual(po0["critic"]["status"], "open")  # verifier coverage / critic note are not coverage review facts

        facts = base + [
            {"id": "f_r1", "fact_type": "observation", "author_role": "recon", "seq": 5, "meta": {}},
            {"id": "f_c1", "fact_type": "coverage", "author_role": "critic", "seq": 6, "meta": {}},
        ]
        po = phase_obligations(facts, True)
        self.assertEqual(po["recon"]["status"], "met")
        self.assertIn("f_r1", po["recon"]["evidence_fact_ids"])
        self.assertEqual(po["critic"]["status"], "met")
        self.assertIn("f_c1", po["critic"]["evidence_fact_ids"])
        self.assertTrue(po["final_verify"]["met"])  # no confirmed candidates -> nothing to final-verify
        self.assertTrue(po["all_met"])
        self.assertEqual(po["total_open"], 0)

    def test_final_verify_requires_final_review_verdict_for_every_confirmed_candidate(self):
        c1 = {"id": "f_c1", "fact_type": "candidate", "author_role": "hunter", "seq": 1, "title": "c1", "meta": {"severity": "high"}}
        c2 = {"id": "f_c2", "fact_type": "candidate", "author_role": "hunter", "seq": 2, "title": "c2", "meta": {}}
        v1_t1 = {"id": "f_v1a", "fact_type": "verdict", "author_role": "verifier", "seq": 3,
                 "meta": {"target_fact_id": "f_c1", "decision": "supported", "gate": "candidate_review"}}
        v1_t2 = {"id": "f_v1b", "fact_type": "verdict", "author_role": "record_verifier", "seq": 4,
                 "meta": {"target_fact_id": "f_c1", "decision": "supported", "gate": "record_review"}}
        v2_t1 = {"id": "f_v2a", "fact_type": "verdict", "author_role": "verifier", "seq": 5,
                 "meta": {"target_fact_id": "f_c2", "decision": "supported", "gate": "candidate_review"}}
        facts = [c1, c2, v1_t1, v1_t2, v2_t1]
        self.assertEqual(evaluate_candidate(c1, facts, True), "confirmed")
        self.assertEqual(evaluate_candidate(c2, facts, True), "pending_record")

        po = phase_obligations(facts, True)
        self.assertEqual(po["final_verify"]["status"], "open")
        self.assertEqual(po["final_verify"]["missing_candidate_ids"], ["f_c1"])
        self.assertEqual(po["final_verify"]["required_count"], 1)  # only confirmed candidates
        # review obligations also expose the post-confirmation final_review gate
        obs = review_obligations(facts, True)
        self.assertEqual([x["candidate_fact_id"] for x in obs["final_review"]], ["f_c1"])
        self.assertEqual(obs["final_review"][0]["role"], "final_verifier")
        self.assertEqual(obligations_brief(facts, True)["final_review_count"], 1)

        # a final_review verdict older than the latest static-gate verdict is stale and ineffective
        stale_final = {"id": "f_fv0", "fact_type": "verdict", "author_role": "final_verifier", "seq": 2,
                       "meta": {"target_fact_id": "f_c1", "decision": "supported", "gate": "final_review"}}
        po_stale = phase_obligations(facts + [stale_final], True)
        self.assertEqual(po_stale["final_verify"]["status"], "open")
        self.assertEqual(review_obligations(facts + [stale_final], True)["final_review"][0]["candidate_fact_id"], "f_c1")

        final_v = {"id": "f_fv1", "fact_type": "verdict", "author_role": "final_verifier", "seq": 6,
                   "meta": {"target_fact_id": "f_c1", "decision": "supported", "gate": "final_review"}}
        facts2 = facts + [final_v]
        # final_review never changes the dual-gate static status
        self.assertEqual(evaluate_candidate(c1, facts2, True), "confirmed")
        po2 = phase_obligations(facts2, True)
        self.assertEqual(po2["final_verify"]["status"], "met")
        self.assertEqual(po2["final_verify"]["verified_count"], 1)
        self.assertEqual(po2["final_verify"]["evidence"][0]["decision"], "supported")
        self.assertTrue(po2["final_verify"]["met"])
        self.assertEqual(review_obligations(facts2, True)["final_review"], [])

        # rejected / unresolved final_review verdict still settles the obligation (never loops)
        final_rej = {"id": "f_fv2", "fact_type": "verdict", "author_role": "final_verifier", "seq": 7,
                     "meta": {"target_fact_id": "f_c1", "decision": "rejected", "gate": "final_review"}}
        po3 = phase_obligations(facts + [final_v, final_rej], True)
        self.assertTrue(po3["final_verify"]["met"])
        self.assertEqual(po3["final_verify"]["verified_count"], 0)
        self.assertEqual(po3["final_verify"]["evidence"][0]["decision"], "rejected")


class PhaseObligationRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)
        self.addCleanup(self.tmp_obj.cleanup)

    def _runner(self, run_id: str, **cfg):
        r = AgentLoopRunner(
            run_id, "phase obligation test", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="scripted", backend=ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def _confirmed_candidate(self, r: AgentLoopRunner, suffix: str = "1"):
        cite = _app_cite()
        h = f"ag_h{suffix}"
        r.store.spawn_agent(r.run_id, h, r.lead_agent_id, "hunter", "hunt sqli", 1, [])
        cand = r._tool_report_fact(h, "hunter", {
            "fact_type": "candidate", "title": f"SQLi candidate {suffix}", "detail": "f-string into SQL",
            "citations": [cite], "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(cand["ok"], cand)
        cid = cand["fact_id"]
        v = f"ag_v{suffix}"
        r.store.spawn_agent(r.run_id, v, r.lead_agent_id, "verifier", "verify", 1, [cid])
        t1 = r._tool_report_fact(v, "verifier", {
            "fact_type": "verdict", "title": "supported", "detail": "confirmed path",
            "target_fact_id": cid, "decision": "supported", "citations": [cite],
        }, [])
        self.assertTrue(t1["ok"], t1)
        rv = f"ag_rv{suffix}"
        r.store.spawn_agent(r.run_id, rv, r.lead_agent_id, "record_verifier", "record review", 1, [cid])
        t2 = r._tool_report_fact(rv, "record_verifier", {
            "fact_type": "verdict", "title": "record supported", "detail": "record chain intact",
            "target_fact_id": cid, "decision": "supported", "citations": [cite],
        }, [])
        self.assertTrue(t2["ok"], t2)
        return cid, cite

    def _satisfy_phase_deliverables(self, r: AgentLoopRunner, cite: dict):
        r.store.spawn_agent(r.run_id, "ag_recon", r.lead_agent_id, "recon", "recon", 1, [])
        rec = r._tool_report_fact("ag_recon", "recon", {
            "fact_type": "observation", "title": "recon observation", "detail": "entry -> sink",
            "citations": [cite],
        }, [])
        self.assertTrue(rec["ok"], rec)
        r.store.spawn_agent(r.run_id, "ag_critic", r.lead_agent_id, "critic", "coverage review", 1, [])
        cov = r._tool_report_fact("ag_critic", "critic", {
            "fact_type": "coverage", "title": "coverage review", "detail": "gaps reviewed",
            "citations": [],
        }, [])
        self.assertTrue(cov["ok"], cov)

    def test_finish_refused_missing_recon_critic_and_final_verify_then_accepted(self):
        r = self._runner("run_phases")
        cid, cite = self._confirmed_candidate(r)

        fin = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
        self.assertFalse(fin["accepted"])
        self.assertEqual(fin["error"], "phase_obligations_open")
        self.assertEqual(fin["missing_phases"], ["recon", "critic", "final_verify"])
        self.assertEqual(fin["phase_obligations"]["final_verify"], "open")
        self.assertIn("recon", fin["detail"])
        self.assertIn("critic", fin["detail"])
        self.assertIn("final_verify", fin["detail"])

        # add recon + critic deliverables -> only final_verify remains open
        self._satisfy_phase_deliverables(r, cite)
        fin2 = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
        self.assertFalse(fin2["accepted"])
        self.assertEqual(fin2["error"], "phase_obligations_open")
        self.assertEqual(fin2["missing_phases"], ["final_verify"])

        # final_verifier may only verify already-confirmed candidates
        cid2 = None
        r.store.spawn_agent(r.run_id, "ag_h9", r.lead_agent_id, "hunter", "hunt", 1, [])
        app_lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
        pending_cite = {"file": "app.py", "line_start": 1, "line_end": 2,
                        "code": "\n".join(app_lines[0:2])}
        pending = r._tool_report_fact("ag_h9", "hunter", {
            "fact_type": "candidate", "title": "pending candidate", "detail": "pending",
            "citations": [pending_cite], "severity": "medium", "cwe": "CWE-89",
        }, [])
        self.assertNotEqual(pending["fact_id"], cid)
        cid2 = pending["fact_id"]
        r.store.spawn_agent(r.run_id, "ag_fv_bad", r.lead_agent_id, "final_verifier", "final verify", 1, [cid2])
        bad = r._tool_report_fact("ag_fv_bad", "final_verifier", {
            "fact_type": "verdict", "title": "final", "detail": "should be rejected",
            "target_fact_id": cid2, "decision": "supported", "citations": [cite],
        }, [])
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "candidate_not_confirmed")
        # settle the second candidate (candidate_review rejected) so it does not block finish
        r.store.spawn_agent(r.run_id, "ag_v9", r.lead_agent_id, "verifier", "verify c2", 1, [cid2])
        v9 = r._tool_report_fact("ag_v9", "verifier", {
            "fact_type": "verdict", "title": "candidate rejected", "detail": "not a finding",
            "target_fact_id": cid2, "decision": "rejected", "citations": [pending_cite],
        }, [])
        self.assertTrue(v9["ok"], v9)

        # hunter cannot sign verdicts even via final_review gate
        forge = r._tool_report_fact("ag_h9", "hunter", {
            "fact_type": "verdict", "title": "forge", "detail": "no",
            "target_fact_id": cid, "decision": "supported", "citations": [cite],
        }, [])
        self.assertFalse(forge["ok"])
        self.assertEqual(forge["error"], "role_forbidden")

        # final_verifier signs final_review; candidate stays confirmed and finish accepts
        r.store.spawn_agent(r.run_id, "ag_fv1", r.lead_agent_id, "final_verifier", "final verify", 1, [cid])
        fv = r._tool_report_fact("ag_fv1", "final_verifier", {
            "fact_type": "verdict", "title": "final verified", "detail": "record re-read",
            "target_fact_id": cid, "decision": "supported", "citations": [cite],
        }, [])
        self.assertTrue(fv["ok"], fv)
        node = r.store.get_node(r.run_id, fv["fact_id"])
        self.assertEqual((node.get("meta") or {}).get("gate"), "final_review")
        facts = r.store.list_nodes(r.run_id, "fact")
        self.assertEqual(evaluate_candidate(r.store.get_node(r.run_id, cid), facts, True), "confirmed")
        ok = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
        self.assertTrue(ok["accepted"], ok)
        self.assertTrue(ok["phase_obligations"]["all_met"])
        # no final_review obligation remains, pending candidate still awaits record_review
        brief = obligations_brief(facts, True)
        self.assertEqual(brief["final_review_count"], 0)

    def test_final_verify_obligation_settles_on_rejected_final_verdict(self):
        r = self._runner("run_phase_rej")
        cid, cite = self._confirmed_candidate(r)
        self._satisfy_phase_deliverables(r, cite)
        r.store.spawn_agent(r.run_id, "ag_fv_r", r.lead_agent_id, "final_verifier", "final verify", 1, [cid])
        rej = r._tool_report_fact("ag_fv_r", "final_verifier", {
            "fact_type": "verdict", "title": "final rejected", "detail": "record no longer holds",
            "target_fact_id": cid, "decision": "rejected", "citations": [cite],
        }, [])
        self.assertTrue(rej["ok"], rej)
        ok = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
        self.assertTrue(ok["accepted"], ok)
        facts = r.store.list_nodes(r.run_id, "fact")
        self.assertEqual(evaluate_candidate(r.store.get_node(r.run_id, cid), facts, True), "confirmed")
        po = phase_obligations(facts, True)
        self.assertEqual(po["final_verify"]["verified_count"], 0)
        self.assertEqual(po["final_verify"]["settled_count"], 1)

    def test_residual_risk_and_config_opt_out_still_work(self):
        r = self._runner("run_phase_residual")
        fin = r._exec_finish(r.lead_agent_id, "done", residual_risk=True)
        self.assertTrue(fin["accepted"])
        self.assertTrue(fin["residual_risk"])

        r2 = self._runner("run_phase_optout", require_phase_obligations=False)
        fin2 = r2._exec_finish(r2.lead_agent_id, "done", residual_risk=False)
        self.assertTrue(fin2["accepted"], fin2)
        self.assertNotIn("phase_obligations", fin2)

    def test_phase_obligation_nodes_live_in_graph_and_process_projection(self):
        r = self._runner("run_phase_nodes")
        facts = r.store.list_nodes(r.run_id, "fact")
        phase_nodes = [f for f in facts if f.get("fact_type") == "phase_obligation"]
        self.assertEqual(len(phase_nodes), 3)
        self.assertEqual({(f.get("meta") or {}).get("phase") for f in phase_nodes}, {"recon", "critic", "final_verify"})
        by_phase = {(f.get("meta") or {}).get("phase"): f for f in phase_nodes}
        self.assertEqual(by_phase["recon"]["title"], "阶段义务 · 侦察")
        self.assertEqual(by_phase["critic"]["title"], "阶段义务 · 覆盖复盘")
        self.assertEqual(by_phase["final_verify"]["title"], "阶段义务 · 独立终验")

        proc = build_process_payload(r.store, r.run_id)
        rf = {f["fact_type"] + ":" + str((f.get("meta") or {}).get("phase")): f
              for f in proc["project"]["facts"] if f["fact_type"] == "phase_obligation"}
        self.assertEqual(len(rf), 3)
        self.assertEqual(rf["phase_obligation:recon"]["type"], "phase_recon")
        self.assertEqual(rf["phase_obligation:critic"]["type"], "phase_critic")
        self.assertEqual(rf["phase_obligation:final_verify"]["type"], "phase_final_verify")
        for phase in ("recon", "critic"):
            item = rf[f"phase_obligation:{phase}"]
            self.assertEqual(item["verdict_label"], "待完成")
            self.assertEqual(item["status"], "open")
            self.assertIn("当前状态：待完成", item["description"])
            self.assertEqual(item["verdict"], "pending")
        fv_item = rf["phase_obligation:final_verify"]
        self.assertEqual(fv_item["verdict_label"], "无需终验")
        self.assertEqual(fv_item["status"], "met")
        self.assertIn("无需终验", fv_item["description"])

        stages = {s["id"]: s for s in proc["auditProcess"]["stages"]}
        self.assertIn(rf["phase_obligation:recon"]["id"], stages["recon"]["fact_ids"])
        self.assertIn(rf["phase_obligation:critic"]["id"], stages["critic"]["fact_ids"])
        self.assertIn(rf["phase_obligation:final_verify"]["id"], stages["record_review"]["fact_ids"])
        self.assertEqual(stages["recon"]["state"], "recorded")
        self.assertEqual(stages["critic"]["state"], "recorded")
        self.assertEqual(proc["auditProcess"]["phase_obligations"]["open_phases"], ["recon", "critic"])

        # Radial JS model shows the three obligation nodes in the corresponding stage drawers
        models = _node_models([["buildLiveModel", [proc]]])
        by = {n["id"]: n for n in models[0]["nodes"]}
        recon_titles = [r_["title"] for r_ in by["recon"]["factRefs"]]
        critic_titles = [r_["title"] for r_ in by["critic"]["factRefs"]]
        record_titles = [r_["title"] for r_ in by["record_review"]["factRefs"]]
        self.assertIn("阶段义务 · 侦察", recon_titles)
        self.assertIn("阶段义务 · 覆盖复盘", critic_titles)
        self.assertIn("阶段义务 · 独立终验", record_titles)

        # Satisfy all phases and verify the live projection flips to met/已完成
        cid, cite = self._confirmed_candidate(r)
        self._satisfy_phase_deliverables(r, cite)
        r.store.spawn_agent(r.run_id, "ag_fv", r.lead_agent_id, "final_verifier", "final verify", 1, [cid])
        fv = r._tool_report_fact("ag_fv", "final_verifier", {
            "fact_type": "verdict", "title": "final verified", "detail": "verified",
            "target_fact_id": cid, "decision": "supported", "citations": [cite],
        }, [])
        self.assertTrue(fv["ok"], fv)
        proc2 = build_process_payload(r.store, r.run_id)
        rf2 = {str((f.get("meta") or {}).get("phase")): f
               for f in proc2["project"]["facts"] if f["fact_type"] == "phase_obligation"}
        for item in rf2.values():
            self.assertEqual(item["verdict_label"], "已完成")
            self.assertEqual(item["status"], "met")
            self.assertIn("当前状态：已完成", item["description"])
        self.assertTrue(proc2["auditProcess"]["phase_obligations"]["all_met"])
        # final_review verdict renders as its own final_verification fact in record_review stage
        final_rf = [f for f in proc2["project"]["facts"] if f["id"] == fv["fact_id"]][0]
        self.assertEqual(final_rf["type"], "final_verification")
        self.assertEqual(final_rf["verdict_label"], "终验通过")
        stages2 = {s["id"]: s for s in proc2["auditProcess"]["stages"]}
        self.assertIn(fv["fact_id"], stages2["record_review"]["fact_ids"])

        # replay fold carries the phase nodes and their derived status
        replay = build_replay_payload(r.store, r.run_id)
        last = replay["frames"][-1]["project"]["facts"]
        last_phases = [f for f in last if f["fact_type"] == "phase_obligation"]
        self.assertEqual(len(last_phases), 3)
        self.assertTrue(all(f["verdict_label"] == "已完成" for f in last_phases))

    def test_to_radial_fact_phase_obligation_without_projection_fallback(self):
        node = {"id": "f_po", "fact_type": "phase_obligation", "title": "阶段义务 · 侦察",
                "detail": "d", "meta": {"phase": "recon"}, "seq": 1}
        rf = to_radial_fact(node)
        self.assertEqual(rf["type"], "phase_recon")
        self.assertEqual(rf["verdict_label"], "阶段义务")
        self.assertEqual(rf["status"], "triaged")


class ScriptedFullRunPhaseTests(unittest.TestCase):
    def test_scripted_full_run_closes_final_review_and_reports_phase_obligations(self):
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "run_scripted_phases"
            runner = AgentLoopRunner(
                "run_scripted_phases", "full audit", SAMPLE_TARGET, run_dir,
                backend_name="scripted", backend=ScriptedBackend(),
            )
            report = runner.run()
            store = GraphStore(run_dir / "graph.sqlite3")
            try:
                agents = store.list_nodes("run_scripted_phases", "agent")
                facts = store.list_nodes("run_scripted_phases", "fact")
            finally:
                store.close()
            self.assertIn(report["status"], ("completed", "completed_with_residuals"))
            self.assertTrue(report["phase_obligations"]["all_met"], report["phase_obligations"])
            self.assertEqual(report["phase_obligations"]["recon"], "met")
            self.assertEqual(report["phase_obligations"]["critic"], "met")
            self.assertEqual(report["phase_obligations"]["final_verify"], "met")
            self.assertIn("阶段义务", report["markdown"])
            final_agents = [a for a in agents if a.get("role") == "final_verifier"]
            self.assertTrue(final_agents)
            final_verdicts = [
                f for f in facts
                if f.get("fact_type") == "verdict" and (f.get("meta") or {}).get("gate") == "final_review"
            ]
            self.assertTrue(final_verdicts)
            confirmed = report["findings"]["confirmed"]
            self.assertTrue(confirmed)
            for item in confirmed:
                self.assertIsNotNone(item.get("final_verification"))
                self.assertEqual(item["final_verification"]["decision"], "supported")
                self.assertEqual(item["confirmation_basis"], "dual_gate_independent_static_review")


if __name__ == "__main__":
    unittest.main()
