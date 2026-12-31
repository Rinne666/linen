"""Graph Agent semantic graph, review-obligation dispatch and non-self-proving runtime gate tests.

Pure stdlib offline tests: Docker execution is replaced by deterministic receipt stubs
in test_graph_agent.py; real Docker differential verification lives in test_runtime_docker_e2e.py.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from agentloop.backends import OpenAIBackend
from agentloop.gates import review_obligations
from agentloop.graph import GraphStore
from agentloop.process_view import build_process_payload
from agentloop.report import build_report
from agentloop.runtime import AgentLoopRunner, build_tool_schemas, evaluate_candidate
from agentloop.sandbox import DockerSandboxRunner, SandboxPolicy, SandboxUnavailable
from agentloop.sandbox.artifacts import ArtifactStore
from agentloop.sandbox.receipt import SandboxReceipt
from agentloop.sandbox.trace import TRACE_PREFIX
from agentloop.server import create_server
from agentloop.source import CitationError, FrozenSource
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _cite():
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": 13, "line_end": 14, "code": "\n".join(lines[12:14])}


def _cite_at(start: int, end: int):
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": start, "line_end": end, "code": "\n".join(lines[start - 1:end])}


# Three non-overlapping evidence spans so multi-candidate tests do not trip MA1 dedupe.
CAND_CITES = [_cite(), _cite_at(19, 20), _cite_at(25, 26)]


def make_fixed_app() -> str:
    text = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8")
    return (
        text.replace('query = f"SELECT id, item, amount FROM orders WHERE id = {order_id}"',
                     'query = "SELECT id, item, amount FROM orders WHERE id = ?"')
        .replace("return execute_raw(query)", "return execute_query(query, (str(order_id),))")
    )


def make_receipt(exit_code: int, stdout: str, stderr: str, policy: SandboxPolicy, *, timed_out: bool = False) -> SandboxReceipt:
    ob, eb = stdout.encode("utf-8"), stderr.encode("utf-8")
    return SandboxReceipt(
        exit_code=exit_code, stdout_preview=stdout[:4000], stderr_preview=stderr[:2000],
        stdout_sha256=hashlib.sha256(ob).hexdigest(), stderr_sha256=hashlib.sha256(eb).hexdigest(),
        stdout_bytes=len(ob), stderr_bytes=len(eb), timed_out=timed_out, duration_ms=5,
        policy_digest=policy.digest(), image=policy.image, isolation="stub:test",
        stdout_text=stdout, stdout_data=ob, stderr_data=eb,
        attestation={"verified": True, "failures": []}, cleanup={"attempted": True, "ok": True, "errors": []},
        runtime=policy.runtime, isolation_class="shared-kernel-container",
    )


class ScenarioRunner:
    """Deterministic sandbox_runner stub: decides by snapshot text, never executes target code on host."""

    def __init__(self, mode: str = "valid"):
        self.mode = mode
        self.calls: list[str] = []
        self.extra_trace: dict[str, list[list[int]]] = {}

    def run(self, *, snapshot_dir: Path, workspace_dir: Path, argv: list[str], policy: SandboxPolicy):
        variant = "vulnerable" if (snapshot_dir / "app.py").read_text(encoding="utf-8").find('f"SELECT') >= 0 else "fixed"
        self.calls.append(variant)
        if self.mode == "unavailable":
            raise SandboxUnavailable("simulated docker daemon offline")

        trace_files = {"app.py": [[13, 14]], **self.extra_trace}
        if self.mode == "self_print":
            trace_files = dict(self.extra_trace)  # no target lines traced on either variant
        trace = {"files": trace_files}
        stderr = TRACE_PREFIX + json.dumps(trace) + "\n"

        if variant == "vulnerable":
            return make_receipt(0, "SQLI_REPRODUCED\n", stderr, policy)

        # fixed variant
        if self.mode == "valid":
            return make_receipt(1, "NOT_REPRODUCED\n", stderr, policy)
        if self.mode == "not_discriminative":
            return make_receipt(0, "SQLI_REPRODUCED\n", stderr, policy)
        if self.mode == "fixed_crash":
            stderr = "Traceback (most recent call last):\nRuntimeError: boom\n" + stderr
            return make_receipt(1, "", stderr, policy)
        if self.mode == "fixed_signal_exit":
            return make_receipt(137, "", stderr, policy)
        return make_receipt(1, "NOT_REPRODUCED\n", stderr, policy)


class TempCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()


class BaseRunnerCase(TempCase):
    def make_runner(self, run_id: str = "run_ga", sandbox_runner=None, **cfg):
        cfg = {**cfg}
        r = AgentLoopRunner(
            run_id, "graph agent test goal", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="scripted", backend=ScriptedBackend(), config=cfg, sandbox_runner=sandbox_runner,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def add_hunter_candidate(self, r: AgentLoopRunner, agent_id: str = "ag_h1", title: str = "SQLi candidate", cite=None):
        r.store.spawn_agent(r.run_id, agent_id, r.lead_agent_id, "hunter", "find SQLi", 1, [])
        out = r._tool_report_fact(agent_id, "hunter", {
            "fact_type": "candidate", "title": title, "detail": "f-string concatenated into SQL query",
            "citations": [cite or _cite()], "severity": "high", "cwe": "CWE-89",
        }, [])
        assert out["ok"], out
        return out["fact_id"]

    def approve_stage1(self, r: AgentLoopRunner, cid: str, agent_id: str = "ag_v1"):
        r.store.spawn_agent(r.run_id, agent_id, r.lead_agent_id, "verifier", "verify candidate", 1, [cid])
        out = r._tool_report_fact(agent_id, "verifier", {
            "fact_type": "verdict", "title": "supported", "detail": "source to sink confirmed",
            "target_fact_id": cid, "decision": "supported", "citations": [_cite()],
        }, [])
        assert out["ok"], out
        return out["fact_id"]

    def verify_args(self, cid: str, **over):
        d = {
            "candidate_fact_id": cid,
            "test_files": [{"path": "poc.py", "content": "# test stub content\nprint('x')\n"}],
            "command": ["python3", "poc.py"],
            "expected_exit_code": 0,
            "expected_stdout_contains": "SQLI_REPRODUCED",
            "fixed_files": [{"path": "app.py", "content": make_fixed_app()}],
            "summary": "SQLi differential reproduction",
        }
        d.update(over)
        return d


class SemanticGraphTests(BaseRunnerCase):
    def test_semantic_links_subgraph_and_derived_status(self):
        r = self.make_runner()
        cid = self.add_hunter_candidate(r)
        r.store.spawn_agent(r.run_id, "ag_t1", r.lead_agent_id, "trace", "trace sink", 1, [])
        obs = r._tool_report_fact("ag_t1", "trace", {
            "fact_type": "observation", "title": "execute_raw helper sink", "detail": "calls cursor.execute without params",
            "citations": [_cite()], "links": [{"target_fact_id": cid, "relation": "supports"}],
        }, [])
        self.assertTrue(obs["ok"], obs)
        vid = self.approve_stage1(r, cid)

        r.store.spawn_agent(r.run_id, "ag_cov", r.lead_agent_id, "hunter", "cov", 1, [])
        cov, _ = r.store.add_fact(
            r.run_id, "ag_cov", "coverage_unit", "覆盖账本", "read app.py", [], {"coverage_id": "ag_cov"},
            links=[{"target_fact_id": cid, "relation": "covers"}],
        )
        types = {e["type"] for e in r.store.list_edges(r.run_id)}
        self.assertTrue({"supports", "assesses", "covers", "references", "produced"} <= types)

        sg = r._tool_query_subgraph({"root_fact_ids": [cid], "depth": 1, "max_nodes": 40})
        self.assertTrue(sg["ok"])
        node_ids = {n["fact_id"] for n in sg["nodes"]}
        self.assertIn(obs["fact_id"], node_ids)
        self.assertIn(vid, node_ids)
        self.assertIn(cov["id"], node_ids)
        cnode = next(n for n in sg["nodes"] if n["fact_id"] == cid)
        self.assertEqual(cnode["status"], "pending_record")
        self.assertTrue(any(e["type"] == "supports" and e["target"] == cid for e in sg["edges"]))
        self.assertTrue(any(e["type"] == "covers" and e["source"] == cov["id"] for e in sg["edges"]))

        # process view exposes derived_status without breaking status='triaged' contract
        payload = build_process_payload(r.store, r.run_id)
        rf = next(x for x in payload["project"]["facts"] if x["id"] == cid)
        self.assertEqual(rf["derived_status"], "pending_record")
        self.assertEqual(rf["status"], "triaged")

        # invalid link fails atomically (no orphan fact persisted)
        before = len(r.store.list_nodes(r.run_id, "fact"))
        bad = r._tool_report_fact("ag_t1", "trace", {
            "fact_type": "observation", "title": "bad link", "detail": "should roll back",
            "citations": [_cite()], "links": [{"target_fact_id": cid, "relation": "destroys"}],
        }, [])
        self.assertFalse(bad["ok"])
        self.assertEqual(len(r.store.list_nodes(r.run_id, "fact")), before)

    def test_subgraph_budget_and_edge_filter(self):
        r = self.make_runner()
        prev = None
        ids = []
        r.store.spawn_agent(r.run_id, "ag_t", r.lead_agent_id, "trace", "trace", 1, [])
        for i in range(6):
            links = [{"target_fact_id": prev, "relation": "derived_from"}] if prev else []
            out = r._tool_report_fact("ag_t", "trace", {
                "fact_type": "observation", "title": f"node {i}", "detail": "chain",
                "citations": [_cite()], "links": links,
            }, [])
            prev = out["fact_id"]
            ids.append(prev)
        d1 = r._tool_query_subgraph({"root_fact_ids": [ids[2]], "depth": 1, "edge_types": ["derived_from"]})
        self.assertEqual(d1["node_count"], 3)  # self + left + right; 1-hop neighbors linked via derived_from
        for e in d1["edges"]:
            self.assertEqual(e["type"], "derived_from")
        capped = r._tool_query_subgraph({"root_fact_ids": [ids[0]], "depth": 3, "max_nodes": 2})
        self.assertLessEqual(capped["node_count"], 2)
        self.assertTrue(capped["truncated"])
        missing = r._tool_query_subgraph({"root_fact_ids": ["f_does_not_exist"]})
        self.assertEqual(missing["missing_fact_ids"], ["f_does_not_exist"])


class ReviewObligationDispatchTests(BaseRunnerCase):
    def test_spawn_reviewers_auto_waves_close_both_gates_and_finish(self):
        r = self.make_runner(require_phase_obligations=False)
        cids = [self.add_hunter_candidate(r, f"ag_h{i}", f"SQLi candidate {i}", cite=CAND_CITES[i]) for i in range(3)]
        self.assertEqual(review_obligations(r.store.list_nodes(r.run_id, "fact"))["total_open"], 3)

        fin1 = r._exec_finish(r.lead_agent_id, "done", False)
        self.assertFalse(fin1["accepted"])
        self.assertEqual(fin1["open_review_obligations"]["unverified_count"], 3)

        roles_seen = []
        orig_loop = r._run_agent_loop

        def spy_loop(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            roles_seen.append((role, list(context_fact_ids)))
            return orig_loop(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root)

        r._run_agent_loop = spy_loop
        # Default one candidate per reviewer: wave 1 closes candidate_review for all 3
        w1 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
        self.assertTrue(w1["ok"], w1)
        self.assertEqual(w1["gate"], "candidate_review")
        self.assertEqual([role for role, _ in roles_seen], ["verifier", "verifier", "verifier"])
        self.assertTrue(all(len(ctx) == 1 for _, ctx in roles_seen))
        self.assertEqual(w1["open_review_obligations"]["unverified_count"], 0)
        self.assertEqual(w1["open_review_obligations"]["pending_record_count"], 3)

        # Wave 2 with gate=auto picks record_review and closes all pending_record
        roles_seen.clear()
        w2 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
        self.assertEqual(w2["gate"], "record_review")
        self.assertTrue(roles_seen)
        self.assertFalse([role for role, _ in roles_seen if role != "record_verifier"])
        self.assertEqual(w2["open_review_obligations"]["unverified_count"], 0)
        self.assertEqual(w2["open_review_obligations"]["pending_record_count"], 0)

        self.assertEqual(w2["open_review_obligations"]["final_review_count"], 3)

        # Wave 3 with gate=auto picks final_review and dispatches fresh final_verifiers
        roles_seen.clear()
        w3 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
        self.assertEqual(w3["gate"], "final_review")
        self.assertTrue(roles_seen)
        self.assertTrue(all(role == "final_verifier" for role, _ in roles_seen))
        self.assertEqual(w3["open_review_obligations"]["final_review_count"], 0)

        w4 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
        self.assertEqual(w4["spawned"], 0)
        fin2 = r._exec_finish(r.lead_agent_id, "done", False)
        self.assertTrue(fin2["accepted"])
        facts = r.store.list_nodes(r.run_id, "fact")
        for cid in cids:
            self.assertEqual(evaluate_candidate(r.store.get_node(r.run_id, cid), facts, True), "confirmed")
            finals = [
                f for f in facts
                if f.get("fact_type") == "verdict"
                and (f.get("meta") or {}).get("target_fact_id") == cid
                and (f.get("meta") or {}).get("gate") == "final_review"
            ]
            self.assertEqual(len(finals), 1)
            self.assertEqual(finals[0]["author_role"], "final_verifier")

    def test_spawn_reviewers_clamps_batch_size_and_preserves_leftover_obligations(self):
        r = self.make_runner()
        for i in range(3):
            self.add_hunter_candidate(r, f"ag_h{i}", f"SQLi candidate {i}", cite=CAND_CITES[i])
        seen = []
        orig_loop = r._run_agent_loop

        self_store = r.store

        def spy2(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            if role == "verifier":
                seen.append(len([x for x in context_fact_ids if (self_store.get_node(r.run_id, x) or {}).get("fact_type") == "candidate"]))
            return orig_loop(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root)

        r._run_agent_loop = spy2
        w1 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto", "candidates_per_task": 99}, [])
        # per_task hard-capped at 2 -> batch sizes {2, 1} (threads finish in either order)
        self.assertEqual(sorted(seen), [1, 2])
        brief = w1["open_review_obligations"]
        waves = 0
        while brief["unverified_count"] or brief["pending_record_count"] or brief["final_review_count"]:
            self.assertLess(waves, 8, f"obligations failed to converge: {brief}")
            w = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "auto"}, [])
            brief = w["open_review_obligations"]
            waves += 1
        self.assertEqual(brief, {"unverified_count": 0, "pending_record_count": 0, "final_review_count": 0,
                                 "needs_tiebreak_count": 0, "unverified_sample_ids": [], "pending_record_sample_ids": [],
                                 "final_review_sample_ids": [], "needs_tiebreak_sample_ids": []})

    def test_role_boundaries_on_new_tools(self):
        r = self.make_runner()
        cid = self.add_hunter_candidate(r)
        r.store.spawn_agent(r.run_id, "ag_rp", r.lead_agent_id, "reproducer", "repro", 1, [cid])
        self.assertEqual(r._exec_tool("ag_h1", "hunter", 1, False, "spawn_reviewers", {}, [])["error"], "role_forbidden")
        self.assertEqual(r._exec_tool("ag_rp", "reproducer", 1, False, "report_fact", {"fact_type": "note", "title": "x", "detail": "y"}, [])["error"], "role_forbidden")
        self.assertEqual(r._exec_tool("ag_rp", "reproducer", 1, False, "verify_runtime", self.verify_args(cid), [])["error"], "candidate_not_reviewed")
        hunter_verify = r._exec_tool("ag_h1", "hunter", 1, False, "verify_runtime", self.verify_args(cid), [])
        self.assertEqual(hunter_verify["error"], "role_forbidden")
        # model cannot forge runtime_verification fact_type via report_fact
        forged = r._tool_report_fact("ag_v1", "verifier", {
            "fact_type": "runtime_verification", "title": "fake", "detail": "fake",
            "citations": [_cite()], "meta_extra": {"runtime_validated": True},
        }, [])
        self.assertFalse(forged["ok"])
        schemas = {t["name"] for t in build_tool_schemas("reproducer", 1, False, 3, True)}
        self.assertIn("verify_runtime", schemas)
        self.assertNotIn("report_fact", schemas)
        self.assertNotIn("spawn_subagent", schemas)

    def test_spawn_context_auto_derived_from_and_lead_spawns_reproducer(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub)
        r.store.spawn_agent(r.run_id, "ag_obs", r.lead_agent_id, "recon", "recon", 1, [])
        obs = r._tool_report_fact("ag_obs", "recon", {
            "fact_type": "observation", "title": "SQL entry observation", "detail": "entry",
            "citations": [_cite()],
        }, [])
        # Candidate spawned with context -> auto derived_from link back to premise fact
        r.store.spawn_agent(r.run_id, "ag_hc", r.lead_agent_id, "hunter", "hunt", 1, [obs["fact_id"]])
        cand = r._tool_report_fact("ag_hc", "hunter", {
            "fact_type": "candidate", "title": "SQLi get_order f-string", "detail": "f-string SQL concat",
            "citations": [_cite()], "severity": "high",
        }, [])
        cid = cand["fact_id"]
        self.assertTrue(any(e["type"] == "derived_from" and e["source"] == cid and e["target"] == obs["fact_id"] for e in r.store.list_edges(r.run_id)))
        sub = r._tool_query_subgraph({"root_fact_ids": [cid], "depth": 1, "edge_types": ["derived_from"]})
        self.assertIn(obs["fact_id"], {n["fact_id"] for n in sub["nodes"]})

        self.approve_stage1(r, cid)
        # Lead spawns reproducer via ordinary spawn_subagent tool; scripted reproducer builds PoC + fixed patch and calls verify_runtime
        spawned = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagent", {
            "role": "reproducer", "mission": f"验证 SQL 候选 {cid}", "context_fact_ids": [cid],
        }, [])
        self.assertTrue(spawned["ok"], spawned)
        self.assertEqual(spawned["role"], "reproducer")
        rep = build_report(r.store, r.run_id, "completed", None, "ok")
        entry = next(x for x in rep["findings"]["unverified_candidates"] if x["fact_id"] == cid)
        self.assertTrue(entry["runtime_validated"], entry)

    def test_cli_verify_sandbox_preflight_exit_code_2(self):
        import contextlib
        import io
        from agentloop.cli import main as cli_main
        bad_job = self.tmp / "bad.json"
        bad_job.write_text(json.dumps({
            "snapshot": str(SAMPLE_TARGET),
            "candidate": {"citations": [{"file": "app.py", "line_start": 13, "line_end": 14}]},
            "test_files": [{"path": "poc.py", "content": "print(1)\n"}],
            "command": ["python3", "poc.py"], "expected_stdout_contains": "X",
            "fixed_files": [],
        }), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli_main(["verify-sandbox", "--job", str(bad_job), "--artifacts-dir", str(self.tmp / "arts")])
        self.assertEqual(rc, 2)


class ReviewReserveTests(BaseRunnerCase):
    """OR1: non-review spawns cannot consume the last slots reserved for review roles."""

    def _stub_loop(self, r: AgentLoopRunner):
        def fake(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} stub done")
            return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                    "summary": f"{role} stub", "fact_ids": [], "suggested_followups": []}
        r._run_agent_loop = fake  # type: ignore[method-assign]

    def test_hunt_cannot_starve_review_slots(self):
        # max_agents=5 -> lead(1) + 4 remaining; reserve = min(4, 5//4) = 1 -> 3 non-review slots.
        r = self.make_runner(max_agents=5, max_depth=2, allow_nested_spawn=True)
        self._stub_loop(r)
        self.assertEqual(r._effective_review_reserve(), 1)
        tasks = [{"role": "hunter", "mission": f"hunt area {i}"} for i in range(4)]
        res = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents", {"tasks": tasks}, [])
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(res["results"]), 3)
        self.assertEqual(res.get("dropped_by_budget"), 1)
        self.assertEqual(r.store.count_agents(r.run_id), 4)
        # A further hunt spawn is refused by the reserve, not by a generic max_agents error.
        res2 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_subagents",
                            {"tasks": [{"role": "hunter", "mission": "hunt 5"}]}, [])
        self.assertFalse(res2["ok"], res2)
        self.assertEqual(res2["error"], "review_slots_reserved", res2)
        self.assertEqual(res2["reserved_for_review"], 1)
        self.assertEqual(res2["open_review_obligations"]["unverified_count"], 0)
        # A hunter from the earlier batch submits a candidate; the reserved slot stays available
        # for spawn_reviewers, which must succeed even though the hunt budget is exhausted.
        hunter_id = res["results"][0]["agent_id"]
        out = r._tool_report_fact(hunter_id, "hunter", {
            "fact_type": "candidate", "title": "Reserve reviewer candidate", "detail": "d",
            "citations": [_cite()], "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(out["ok"], out)
        res3 = r._exec_tool(r.lead_agent_id, "lead", 0, True, "spawn_reviewers", {"gate": "candidate_review"}, [])
        self.assertTrue(res3["ok"], res3)
        self.assertEqual(len(res3.get("results") or []), 1, res3)
        self.assertEqual(res3["results"][0]["role"], "verifier")


class RuntimeVerificationGateTests(BaseRunnerCase):
    def run_reproducer_tool(self, r: AgentLoopRunner, cid: str, stub, rid: str = "ag_rp"):
        r.store.spawn_agent(r.run_id, rid, r.lead_agent_id, "reproducer", "repro", 1, [cid])
        r.sandbox_runner = stub
        produced = []
        out = r._exec_tool(rid, "reproducer", 1, False, "verify_runtime", self.verify_args(cid), produced)
        return out, produced

    def test_valid_differential_sets_runtime_validated_in_report_graph_and_http(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub)
        cid = self.add_hunter_candidate(r)
        self.approve_stage1(r, cid)
        out, produced = self.run_reproducer_tool(r, cid, stub)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["verdict"], "validated", out)
        self.assertTrue(out["runtime_validated"])
        self.assertTrue(out["trace_ranges_hit_vulnerable"])
        self.assertTrue(out["trace_ranges_hit_fixed"])
        self.assertEqual(len(stub.calls), 2)  # vulnerable + fixed

        rt_node = r.store.get_node(r.run_id, out["fact_id"])
        self.assertEqual(rt_node["fact_type"], "runtime_verification")
        self.assertEqual(rt_node["author_role"], "reproducer")
        self.assertTrue(any(e["type"] == "supports" and e["source"] == rt_node["id"] and e["target"] == cid for e in r.store.list_edges(r.run_id)))

        rep = build_report(r.store, r.run_id, "completed", None, "ok")
        entry = next(x for x in rep["findings"]["unverified_candidates"] if x["fact_id"] == cid)
        self.assertTrue(entry["runtime_validated"])
        self.assertEqual(entry["runtime_verification"]["verdict"], "validated")
        self.assertEqual(rep["metrics"]["runtime_verifications"]["runtime_validated_candidates"], 1)

        # Content-addressed evidence includes exact PoC bundle and negative-control patch content
        arts = ArtifactStore(Path(r.run_dir) / "artifacts")
        job = json.loads(arts.get_bytes(entry["runtime_verification"]["job_artifact"]).decode("utf-8"))
        self.assertTrue(job["test_files"][0]["content"])
        self.assertIn("execute_query", job["fixed_files"][0]["content"])
        result_doc = json.loads(arts.get_bytes(entry["runtime_verification"]["result_artifact"]).decode("utf-8"))
        self.assertEqual(result_doc["verdict"], "validated")
        self.assertTrue(all(run["receipt"]["attestation"]["verified"] for run in result_doc["runs"]))

        # HTTP artifact + report endpoints expose it (server reads same run_dir under runs_root)
        runs_root = r.run_dir.parent
        httpd = create_server("127.0.0.1", 0, runs_root=str(runs_root), default_target=str(SAMPLE_TARGET))
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        with urllib.request.urlopen(f"{base}/api/runs/{r.run_id}/artifact/{entry['runtime_verification']['result_artifact']}", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode())["verdict"], "validated")
        self.assertEqual(stub.calls.count("vulnerable"), 1)

    def test_self_print_marker_without_target_trace_never_validates(self):
        stub = ScenarioRunner("self_print")
        r = self.make_runner(sandbox_runner=stub)
        cid = self.add_hunter_candidate(r)
        self.approve_stage1(r, cid)
        out, _ = self.run_reproducer_tool(r, cid, stub)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["verdict"], "not_reproduced")
        self.assertFalse(out["runtime_validated"])
        rep = build_report(r.store, r.run_id, "completed", None, "")
        item = next(x for x in rep["findings"]["unverified_candidates"] if x["fact_id"] == cid)
        self.assertFalse(item["runtime_validated"])

    def test_non_discriminative_and_crashing_negative_controls_fail_closed(self):
        for mode, expected in [("not_discriminative", "not_discriminative"), ("fixed_crash", "invalid_negative_control"), ("fixed_signal_exit", "invalid_negative_control")]:
            with self.subTest(mode=mode):
                stub = ScenarioRunner(mode)
                r = self.make_runner(run_id=f"run_{mode}", sandbox_runner=stub)
                cid = self.add_hunter_candidate(r)
                self.approve_stage1(r, cid)
                out, _ = self.run_reproducer_tool(r, cid, stub)
                self.assertEqual(out["verdict"], expected, out)
                self.assertFalse(out["runtime_validated"])

    def test_preflight_rejects_missing_or_broken_negative_control_without_burning_budget(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub, max_runtime_verifications=2)
        cid = self.add_hunter_candidate(r)
        self.approve_stage1(r, cid)
        r.store.spawn_agent(r.run_id, "ag_rp", r.lead_agent_id, "reproducer", "repro", 1, [cid])
        bad_args_list = [
            self.verify_args(cid, fixed_files=[]),
            self.verify_args(cid, fixed_files=[{"path": "app.py", "content": "def broken(:\n"}]),
            self.verify_args(cid, fixed_files=[{"path": "app.py", "content": (SAMPLE_TARGET / "app.py").read_text()}]),
            self.verify_args(cid, fixed_files=[{"path": "../outside.py", "content": "x = 1\n"}]),
            self.verify_args(cid, command=["python3", "-c", "print('x')"]),
        ]
        for ba in bad_args_list:
            res = r._exec_tool("ag_rp", "reproducer", 1, False, "verify_runtime", ba, [])
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["error"], "sandbox_input_invalid", res)
            self.assertFalse(res.get("budget_charged", True))
        self.assertEqual(r._runtime_reserved, 0)
        self.assertEqual(stub.calls, [])

    def test_doc_citations_are_not_trace_targets_but_py_range_still_required(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub)
        sec_lines = (SAMPLE_TARGET / "SECURITY.md").read_text(encoding="utf-8").splitlines()
        doc_cite = {"file": "SECURITY.md", "line_start": 3, "line_end": 3, "code": sec_lines[2]}
        r.store.spawn_agent(r.run_id, "ag_h_doc", r.lead_agent_id, "hunter", "find SQLi", 1, [])
        out = r._tool_report_fact("ag_h_doc", "hunter", {
            "fact_type": "candidate", "title": "SQLi with contract citation",
            "detail": "candidate cites both SECURITY.md and app.py",
            "citations": [_cite(), doc_cite], "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(out["ok"], out)
        cid = out["fact_id"]
        self.approve_stage1(r, cid)
        res, _ = self.run_reproducer_tool(r, cid, stub)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["verdict"], "validated", res)
        self.assertTrue(res["runtime_validated"])
        self.assertEqual([c["file"] for c in res["trace_citations"]], ["app.py"])
        self.assertEqual([c["file"] for c in res["doc_citations"]], ["SECURITY.md"])
        rt = r.store.get_node(r.run_id, res["fact_id"])
        self.assertEqual([c["file"] for c in rt["meta"]["trace_citations"]], ["app.py"])
        self.assertEqual([c["file"] for c in rt["meta"]["doc_citations"]], ["SECURITY.md"])

    def test_doc_only_candidate_is_rejected_before_docker_without_burning_budget(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub, max_runtime_verifications=2)
        sec_lines = (SAMPLE_TARGET / "SECURITY.md").read_text(encoding="utf-8").splitlines()
        doc_cite = {"file": "SECURITY.md", "line_start": 3, "line_end": 3, "code": sec_lines[2]}
        r.store.spawn_agent(r.run_id, "ag_h_doconly", r.lead_agent_id, "hunter", "doc only", 1, [])
        out = r._tool_report_fact("ag_h_doconly", "hunter", {
            "fact_type": "candidate", "title": "Doc-only candidate", "detail": "no python citation",
            "citations": [doc_cite], "severity": "low", "cwe": "CWE-1000",
        }, [])
        self.assertTrue(out["ok"], out)
        cid = out["fact_id"]
        self.approve_stage1(r, cid)
        r.store.spawn_agent(r.run_id, "ag_rp_doc", r.lead_agent_id, "reproducer", "repro", 1, [cid])
        res = r._exec_tool("ag_rp_doc", "reproducer", 1, False, "verify_runtime", self.verify_args(cid), [])
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["error"], "sandbox_input_invalid", res)
        self.assertIn("没有任何 Python (.py) 代码引用", res["detail"])
        self.assertFalse(res.get("budget_charged", True))
        self.assertEqual(r._runtime_reserved, 0)
        self.assertEqual(stub.calls, [])

    def test_sandbox_unavailable_is_fail_closed_and_consumes_budget(self):
        stub = ScenarioRunner("unavailable")
        r = self.make_runner(sandbox_runner=stub, max_runtime_verifications=1)
        cid = self.add_hunter_candidate(r)
        self.approve_stage1(r, cid)
        out1, _ = self.run_reproducer_tool(r, cid, stub)
        self.assertEqual(out1["verdict"], "sandbox_unavailable")
        self.assertFalse(out1["runtime_validated"])
        out2 = r._exec_tool("ag_rp", "reproducer", 1, False, "verify_runtime", self.verify_args(cid), [])
        self.assertEqual(out2["error"], "max_runtime_verifications_reached")

    def test_latest_attempt_wins_and_model_meta_cannot_forge_runtime_validated(self):
        stub = ScenarioRunner("valid")
        r = self.make_runner(sandbox_runner=stub)
        cid = self.add_hunter_candidate(r)
        self.approve_stage1(r, cid)
        out1, _ = self.run_reproducer_tool(r, cid, stub, "ag_rp1")
        self.assertTrue(out1["runtime_validated"])
        # Second run fails -> latest code-verified verdict wins (no cherry-picking an earlier pass)
        stub.mode = "self_print"
        r.store.spawn_agent(r.run_id, "ag_rp2", r.lead_agent_id, "reproducer", "repro2", 1, [cid])
        out2 = r._exec_tool("ag_rp2", "reproducer", 1, False, "verify_runtime", self.verify_args(cid, summary="retry"), [])
        self.assertFalse(out2["runtime_validated"])
        rep = build_report(r.store, r.run_id, "completed", None, "")
        item = next(x for x in rep["findings"]["unverified_candidates"] if x["fact_id"] == cid)
        self.assertFalse(item["runtime_validated"])

        # Verifier trying to sneak runtime_validated=true in meta_extra is stripped
        v = r._tool_report_fact("ag_v1", "verifier", {
            "fact_type": "observation", "title": "claim", "detail": "meta spoof",
            "citations": [_cite()], "meta_extra": {"runtime_validated": True},
        }, [])
        self.assertTrue(v["ok"])
        self.assertFalse(r.store.get_node(r.run_id, v["fact_id"])["meta"]["runtime_validated"])


class SourceAndHardeningTests(TempCase):
    def test_symlink_files_never_escape_snapshot(self):
        target = self.tmp / "target"
        target.mkdir()
        (target / "ok.py").write_text("print('ok')\n", encoding="utf-8")
        outside = self.tmp / "secret.py"
        outside.write_text("SECRET = 'outside'\n", encoding="utf-8")
        (target / "leak.py").symlink_to(outside)
        os.symlink(str(self.tmp), str(target / "dirlink"), target_is_directory=True)
        snap = FrozenSource.build(target, self.tmp / "snap")
        self.assertIn("ok.py", snap.manifest)
        self.assertNotIn("leak.py", snap.manifest)
        self.assertFalse(any(k.startswith("dirlink/") for k in snap.manifest))

    def test_citation_rejects_whitespace_tampering(self):
        src = FrozenSource.build(SAMPLE_TARGET, self.tmp / "snap")
        real = _cite()
        src.verify_citations([{**real, "code": real["code"] + "\n"}])  # trailing newline tolerated
        with self.assertRaises(CitationError):
            src.verify_citations([{**real, "code": "  " + real["code"]}])
        with self.assertRaises(CitationError):
            src.verify_citations([{**real, "code": real["code"] + "  "}])

    def test_env_api_key_not_sent_to_unrelated_base_url(self):
        env = dict(os.environ, OPENAI_API_KEY="env-secret-key", OPENAI_BASE_URL="https://official.example/v1")
        env.pop("HARNESS_API_KEY", None)
        with mock.patch.dict(os.environ, env, clear=True):
            b = OpenAIBackend(base_url="https://attacker.example/v1")
            self.assertEqual(b.api_key, "")
            b_same = OpenAIBackend(base_url="https://official.example/v1")
            self.assertEqual(b_same.api_key, "env-secret-key")
            b_explicit = OpenAIBackend(base_url="https://custom.example/v1", api_key="explicit-k")
            self.assertEqual(b_explicit.api_key, "explicit-k")


class HttpSecurityAndDockerAttestationTests(TempCase):
    def test_csrf_origin_and_content_type_guards(self):
        httpd = create_server("127.0.0.1", 0, runs_root=str(self.tmp / "runs"), default_target=str(SAMPLE_TARGET))
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"

        def post(headers, body=b'{"backend":"openai"}'):
            req = urllib.request.Request(base + "/api/runs", data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code

        self.assertEqual(post({"Content-Type": "application/json", "Origin": "https://evil.example"}), 403)
        self.assertEqual(post({"Content-Type": "text/plain"}, b'{"backend":"openai"}'), 415)
        # Valid non-Origin POST without body passes guard and hits route (404 for unknown run, no run spawned)
        stop_req = urllib.request.Request(base + "/api/runs/run_missing/stop", method="POST")
        try:
            with urllib.request.urlopen(stop_req, timeout=5) as r:
                status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
        self.assertEqual(status, 404)

    def test_ported_docker_attestation_refuses_start_on_policy_drift(self):
        fake_docker = HERE / "fake_docker.py"
        state_dir = self.tmp / "fake-state"
        state_dir.mkdir()
        wrapper = self.tmp / "docker-fake"
        wrapper.write_text(
            f"#!/bin/sh\nFAKE_DOCKER_STATE={str(state_dir)!r} exec {sys.executable!r} {str(fake_docker)!r} \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)
        snap = self.tmp / "repo"
        snap.mkdir()
        (snap / "app.py").write_text("x = 1\n")
        pol = SandboxPolicy(timeout_seconds=5)
        ws = self.tmp / "ws1"
        ws.mkdir()

        env_clean = {k: v for k, v in os.environ.items() if not k.startswith("FAKE_DOCKER_")}
        with mock.patch.dict(os.environ, env_clean, clear=True):
            runner = DockerSandboxRunner(docker_bin=str(wrapper), policy=pol)
            good_ws = self.tmp / "ws_good"
            good_ws.mkdir()
            rec = runner.run(snapshot_dir=snap, workspace_dir=good_ws, argv=["python3", "-c", "pass"], policy=pol)
            self.assertTrue(rec.attestation_verified)
            self.assertFalse(rec.cleanup_failed)

            for flag_env in ("FAKE_DOCKER_NETWORK_MODE", "FAKE_DOCKER_EXTRA_MOUNT", "FAKE_DOCKER_UNCONFINED"):
                calls_file = state_dir / "calls.jsonl"
                if calls_file.exists():
                    calls_file.unlink()
                val = {"FAKE_DOCKER_NETWORK_MODE": "bridge"}.get(flag_env, "1")
                bad_ws = self.tmp / f"ws_{flag_env}"
                bad_ws.mkdir()
                with mock.patch.dict(os.environ, {flag_env: val}):
                    with self.assertRaises(Exception):
                        runner.run(snapshot_dir=snap, workspace_dir=bad_ws, argv=["python3", "x.py"], policy=pol)
                calls = [json.loads(l) for l in calls_file.read_text().splitlines()] if calls_file.exists() else []
                self.assertFalse(any(c and c[0] == "start" for c in calls), f"container started despite failed attestation: {flag_env}")


if __name__ == "__main__":
    unittest.main()
