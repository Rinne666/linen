"""Node contract tests for vendored audit-radial.js (backward compatibility + new features)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

STATIC = Path(__file__).resolve().parents[1] / "agentloop" / "static"
MODULE = STATIC / "audit-radial.js"
DEMO = STATIC / "demo"


def node_call_batch(calls):
    node = shutil.which("node")
    if node is None:
        raise unittest.SkipTest("node binary required for JS model tests")
    script = f"""
const api = require({json.dumps(str(MODULE))});
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = input.map(([fn, args]) => api[fn](...args));
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(["node", "-e", script], input=json.dumps(calls), capture_output=True, text=True, check=True, timeout=20)
    return json.loads(proc.stdout)


def stage(sid, state, fact_ids=(), intent_ids=(), tasks=0):
    return {"id": sid, "title": sid, "state": state, "fact_ids": list(fact_ids), "intent_ids": list(intent_ids),
            "counts": {"facts": len(fact_ids), "tasks": tasks, "runs": 0}}


def audit(stages, facts=(), findings=(), coverage_counts=None, run_status="in_progress"):
    return {"registered": True, "run_status": run_status, "coverage_state": "in_progress",
            "coverage_counts": coverage_counts or {}, "stages": stages, "facts": list(facts), "findings": list(findings)}


class RadialModelContractTests(unittest.TestCase):
    def test_original_contracts_and_extensions(self):
        stages1 = [
            stage("snapshot", "recorded"), stage("recon", "recorded", ["fa"], ["ia"], 1),
            *[stage(s, "not_recorded") for s in ("coverage", "hunt", "critic", "candidate_review", "record_review", "report")],
        ]
        facts1 = [{"id": "fa", "type": "architecture_map", "title": "架构图"}]
        project1 = {"project": {"title": "t", "status": "active"}, "facts": facts1, "intents": []}

        stages2 = [stage("candidate_review", "recorded", ["r1"]), stage("record_review", "running", ["f1", "n1"])] + [
            stage(s, "not_recorded") for s in ("snapshot", "recon", "coverage", "hunt", "critic", "report")
        ]
        facts2 = [{"id": "f1", "type": "reproduction", "verdict": "observed"}, {"id": "n1", "type": "negative_control", "verdict": "negative_control_failed"}]
        facts2_ok = facts2 + [{"id": "v1", "type": "finding_verified", "verdict": "runtime_verified"}]

        facts3 = [{"id": "r1", "type": "finding_record", "verdict": "rejected"}, {"id": "r2", "type": "finding_record", "verdict": "not_supported"}]
        stages3 = [stage("candidate_review", "recorded", ["r1", "r2"])]

        fFinal = [{"id": "f_arch", "type": "architecture_map"}, {"id": "f_ver", "type": "finding_verified"}]
        stages4 = [stage("report", "recorded", ["f_ver"]), stage("recon", "recorded", ["f_arch"])]
        au4 = audit(stages4, fFinal, [{"fact_ids": ["f_ver"]}])
        rep = {"active": True, "frameIndex": 0, "frames": [
            {"project": {"facts": [], "intents": []}},
            {"project": {"facts": [fFinal[0]], "intents": []}},
            {"project": {"facts": fFinal, "intents": []}},
        ]}

        sat_subs = [{"id": "a1", "role": "verifier", "title": "初核", "stage_id": "candidate_review", "state": "running", "steps": 2, "tokens": 500, "fact_ids": ["fa"], "mission": "复核"}]
        sat_proj = {"project": {"title": "t"}, "facts": facts1, "intents": [{"id": "it_a1", "type": "verify-candidate", "worker": "a1", "concluded_at": None}], "subagents": sat_subs}
        sat_stages = [stage("snapshot", "recorded", ["fa"]), stage("candidate_review", "running", [], ["it_a1"], 1)]

        calls = [
            ["buildLiveModel", [{"auditProcess": audit(stages1, facts1), "project": project1}]],
            ["buildLiveModel", [{"auditProcess": audit(stages1, facts1), "project": project1, "showFullSkeleton": True}]],
            ["buildLiveModel", [{"auditProcess": audit(stages2, facts2, [], {"deferred": 1}, "incomplete"), "project": {"facts": facts2, "intents": []}}]],
            ["buildLiveModel", [{"auditProcess": audit(stages2, facts2_ok, [{"fact_ids": ["v1"]}]), "project": {"facts": facts2_ok, "intents": []}}]],
            ["buildLiveModel", [{"auditProcess": audit(stages3, facts3), "project": {"facts": facts3, "intents": []}}]],
            ["buildLiveModel", [{"auditProcess": au4, "project": {"facts": fFinal, "intents": []}, "replay": dict(rep, frameIndex=0)}]],
            ["buildLiveModel", [{"auditProcess": au4, "project": {"facts": fFinal, "intents": []}, "replay": dict(rep, frameIndex=1)}]],
            ["buildLiveModel", [{"auditProcess": au4, "project": {"facts": fFinal, "intents": []}, "replay": dict(rep, frameIndex=2)}]],
            ["buildLiveModel", [{"auditProcess": audit(sat_stages, facts1), "project": sat_proj, "hubSub": "running · 子代理1"}]],
        ]
        r = node_call_batch(calls)
        by = lambda m, i: next(n for n in m["nodes"] if n["id"] == i)

        self.assertTrue(by(r[0], "recon")["visible"] and not by(r[0], "report")["visible"] and not by(r[0], "confirmed")["visible"])
        self.assertTrue(by(r[1], "report")["skeleton"] and "已披露 2/8 阶段" in r[1]["summary"]["text"])
        self.assertFalse(by(r[2], "confirmed")["visible"] and not by(r[2], "unresolved")["visible"])
        self.assertTrue(by(r[3], "confirmed")["visible"])
        self.assertTrue(by(r[4], "rejected")["visible"] and "误报 2" in r[4]["summary"]["text"])
        self.assertFalse(by(r[5], "confirmed")["visible"] or by(r[5], "report")["visible"])
        self.assertTrue(by(r[6], "recon")["visible"] and not by(r[6], "confirmed")["visible"])
        self.assertTrue(by(r[7], "confirmed")["visible"])

        sats = [n for n in r[8]["nodes"] if n["shape"] == "sat"]
        self.assertEqual(len(sats), 1)
        self.assertEqual(sats[0]["agentId"], "a1")
        self.assertTrue(sats[0]["active"])
        self.assertIn("子代理1", by(r[8], "kernel")["sub"])

    def test_sim_fixtures_monotonic_and_terminal(self):
        feeds = [json.loads((DEMO / f"audit-radial-sim-{n}.json").read_text(encoding="utf-8")) for n in ("a", "b", "c")]
        calls = []
        for f in feeds:
            self.assertTrue(f["meta"]["simulation"] is True)
            for i in range(len(f["frames"])):
                calls.append(["buildSimModel", [f, i]])
        outs = node_call_batch(calls)
        pos = 0
        for f, exp_c in zip(feeds, (True, False, False)):
            prev = set()
            for _ in f["frames"]:
                m = outs[pos]
                pos += 1
                vis = {n["id"] for n in m["nodes"] if n["visible"]}
                self.assertTrue(prev.issubset(vis))
                for e in m["edges"]:
                    if e["visible"]:
                        self.assertIn(e["from"], vis)
                        self.assertIn(e["to"], vis)
                prev = vis
            final = outs[pos - 1]
            by = {n["id"]: n for n in final["nodes"]}
            self.assertEqual(by["confirmed"]["visible"], exp_c)
            self.assertTrue(by["rejected"]["visible"])
            if not exp_c:
                self.assertTrue(by["unresolved"]["visible"])


if __name__ == "__main__":
    unittest.main()
