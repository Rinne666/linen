"""P1 batch 5: LP7 retry/breaker, LP8 output robustness, LH4 convergence, SEC6 injection, SEC7 redaction/pruning."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from agentloop.backends import BackendError, OpenAIBackend, _parse_retry_after
from agentloop.cli import main as cli_main
from agentloop.gates import convergence_assessment
from agentloop.harness import unwrap_untrusted_output
from agentloop.maintenance import backup_entries, classify_runs, prune_runs
from agentloop.redact import redact_text
from agentloop.report import build_report
from agentloop.runtime import AgentLoopRunner
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"
REDTEAM_TARGET = HERE.parent / "examples" / "redteam-injection" / "target"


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

    def make_runner(self, run_id: str, target: Path = SAMPLE_TARGET, backend=None, **cfg):
        cfg.setdefault("require_phase_obligations", False)
        r = AgentLoopRunner(
            run_id, "p1 security/resilience test", target, self.tmp / run_id,
            backend_name="fake" if backend is not None else "scripted",
            backend=backend or ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        self.addCleanup(r.close_memory)
        return r


class RetryPolicyTests(_Case):
    def test_retry_after_header_parsed_and_respected_by_backend(self):
        self.assertEqual(_parse_retry_after({"Retry-After": "3"}), 3.0)
        self.assertIsNone(_parse_retry_after({"Retry-After": "soon"}))
        self.assertIsNone(_parse_retry_after({}))

        calls = []
        responses = [
            BackendError("HTTP 429", kind="rate_limited", status=429, retry_after=2.0),
            {"choices": [{"message": {"content": "ok", "tool_calls": []}, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}},
        ]

        def fake_http(*a, **k):
            item = responses[len(calls)]
            calls.append(item)
            if isinstance(item, Exception):
                raise item
            return item

        sleeps = []
        with mock.patch("agentloop.backends._http_json", side_effect=fake_http), \
                mock.patch("agentloop.backends.time.sleep", side_effect=lambda s: sleeps.append(s)):
            out = OpenAIBackend(base_url="http://127.0.0.1:1/v1", api_key="k", model="m", max_retries=2).chat(
                [{"role": "user", "content": "x"}], [], timeout=30)
        self.assertEqual(len(calls), 2)
        self.assertIn(2.0, [round(s, 3) for s in sleeps])
        self.assertEqual(out["content"], "ok")

    def test_runtime_honors_retry_after_and_opens_circuit_after_transport_failures(self):
        class FlakyBackend:
            model = "flaky"

            def __init__(self):
                self.calls = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                if self.calls == 1:
                    raise BackendError("429 slow down", kind="rate_limited", status=429, retry_after=1.5)
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        sleeps = []
        b = FlakyBackend()
        r = self.make_runner("run_retry", backend=b, api_max_retries=2)
        with mock.patch("agentloop.runtime.time.sleep", side_effect=lambda s: sleeps.append(s)):
            out = r._run_agent_loop(r.lead_agent_id, "lead", "retry", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        self.assertEqual(b.calls, 2)
        self.assertIn(1.5, [round(s, 3) for s in sleeps])
        retries = [json.loads(e["payload"]["text"]) for e in r.store.events_since(r.run_id)
                   if e["type"] == "agent.step" and e["payload"].get("kind") == "api_retry"]
        self.assertEqual(len(retries), 1)
        self.assertEqual(retries[0]["retry_after"], 1.5)

        class DownBackend:
            model = "down"

            def __init__(self):
                self.calls = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                raise BackendError("socket closed", kind="transport")

        down = DownBackend()
        r2 = self.make_runner("run_breaker", backend=down, api_max_retries=10, transport_breaker_failures=3)
        with mock.patch("agentloop.runtime.time.sleep", side_effect=lambda s: None):
            out2 = r2._run_agent_loop(r2.lead_agent_id, "lead", "breaker", 0, None, [], True)
        self.assertEqual(out2["state"], "failed")
        self.assertIn("transport_circuit_open", out2["error"])
        self.assertEqual(down.calls, 3)


class OutputRobustnessTests(_Case):
    def test_truncated_length_output_is_not_executed_and_empty_output_stalls(self):
        class TruncBackend:
            model = "trunc"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {
                        "content": "", "finish_reason": "length",
                        "tool_calls": [{"id": "t1", "name": "report_fact",
                                        "arguments": {"__invalid_json__": '{"fact_type":"note","title":"x'}}],
                        "usage": {"total": 1},
                    }
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "recovered"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_trunc", backend=TruncBackend())
        out = r._run_agent_loop(r.lead_agent_id, "lead", "trunc", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        steps = [e["payload"] for e in r.store.events_since(r.run_id)
                 if e["type"] == "agent.step" and e["payload"].get("kind") == "tool_turn"]
        first_result = json.loads(steps[0]["results"][0]["preview"])
        self.assertFalse(first_result["ok"])
        self.assertEqual(first_result["error"], "output_truncated")
        self.assertTrue(first_result["retryable"])
        self.assertEqual(r.store.list_nodes(r.run_id, "fact")[0]["fact_type"], "source_snapshot")

        class EmptyBackend:
            model = "empty"

            def __init__(self):
                self.calls = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.calls += 1
                return {"content": "", "tool_calls": [], "usage": {"total": 1}, "finish_reason": "stop"}

        eb = EmptyBackend()
        r2 = self.make_runner("run_empty", backend=eb)
        out2 = r2._run_agent_loop(r2.lead_agent_id, "lead", "empty", 0, None, [], True)
        self.assertEqual(out2["state"], "stalled")
        self.assertEqual(out2["error"], "empty_response")
        self.assertEqual(eb.calls, 2)
        kinds = [e["payload"].get("kind") for e in r2.store.events_since(r2.run_id) if e["type"] == "agent.step"]
        self.assertIn("empty_response_nudge", kinds)

    def test_duplicate_tool_call_ids_are_deduped(self):
        seen_tool_msgs = []

        class DupBackend:
            model = "dup"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1}, "tool_calls": [
                        _tc("same", "read_code_slice", {"file": "app.py", "start_line": 1, "end_line": 2}),
                        _tc("same", "read_code_slice", {"file": "app.py", "start_line": 10, "end_line": 12}),
                    ]}
                seen_tool_msgs.extend(m for m in messages if m.get("role") == "tool")
                return {"content": "", "tool_calls": [_tc("f1", "finish", {"summary": "ok"})],
                        "usage": {"total": 1}, "finish_reason": "tool_calls"}

        r = self.make_runner("run_dupid", backend=DupBackend())
        out = r._run_agent_loop(r.lead_agent_id, "lead", "dup", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(seen_tool_msgs), 1)
        payload = json.loads(unwrap_untrusted_output(seen_tool_msgs[0]["content"]))
        self.assertEqual(payload["start_line"], 1)
        kinds = [e["payload"].get("kind") for e in r.store.events_since(r.run_id) if e["type"] == "agent.step"]
        self.assertIn("duplicate_tool_call_ids", kinds)


class ConvergenceTests(_Case):
    def test_gate_projection_reasons(self):
        cand = {"id": "c1", "fact_type": "candidate", "title": "t", "meta": {}}
        conv = convergence_assessment([cand], code_files_total=2, code_files_read=1,
                                      threshold=0.6, critic_done=True, stagnant_steps=3, stagnant_required=3)
        self.assertFalse(conv["converged"])
        self.assertTrue(any(r.startswith("review_obligations_open") for r in conv["reasons"]))
        self.assertTrue(any(r.startswith("coverage_below_threshold") for r in conv["reasons"]))
        ok = convergence_assessment([], code_files_total=2, code_files_read=2,
                                    threshold=0.5, critic_done=True, stagnant_steps=3, stagnant_required=3)
        self.assertTrue(ok["converged"])
        self.assertTrue(ok["can_finish"])

    def test_runtime_emits_convergence_hint_and_enforces_status_when_configured(self):
        class ReadThenFinish:
            model = "conv"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1}, "tool_calls": [
                        _tc("r1", "read_code_slice", {"file": "app.py", "start_line": 1, "end_line": 40}),
                        _tc("r2", "read_code_slice", {"file": "auth.py", "start_line": 1, "end_line": 40}),
                        _tc("r3", "read_code_slice", {"file": "db.py", "start_line": 1, "end_line": 40}),
                    ]}
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "done"})]}

        r = self.make_runner("run_conv", backend=ReadThenFinish(), convergence_stagnant_steps=0)
        r.store.spawn_agent(r.run_id, "ag_crit", r.lead_agent_id, "critic", "critic stub", 1, [])
        r.store.finish_agent(r.run_id, "ag_crit", "completed", summary="covered")
        out = r._run_agent_loop(r.lead_agent_id, "lead", "conv", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        events = r.store.events_since(r.run_id)
        ready = [e for e in events if e["type"] == "agent.step" and e["payload"].get("kind") == "convergence_ready"]
        self.assertEqual(len(ready), 1)
        tool_turns = [e["payload"] for e in events if e["type"] == "agent.step" and e["payload"].get("kind") == "tool_turn"]
        finish_result = json.loads(tool_turns[-1]["results"][0]["preview"])
        self.assertTrue(finish_result["convergence"]["converged"], finish_result.get("convergence"))

        # require_convergence=True with only 1/4 files read -> incomplete with reason
        class OneRead:
            model = "one"

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                            "tool_calls": [_tc("r1", "read_code_slice", {"file": "app.py", "start_line": 1, "end_line": 40})]}
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "partial"})]}

        r2 = self.make_runner("run_conv2", backend=OneRead(), convergence_stagnant_steps=0, require_convergence=True)
        r2.store.spawn_agent(r2.run_id, "ag_crit", r2.lead_agent_id, "critic", "critic stub", 1, [])
        r2.store.finish_agent(r2.run_id, "ag_crit", "completed", summary="covered")
        report = r2.run()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["stop_reason"], "convergence_not_met")
        self.assertFalse(report["convergence"]["converged"])
        self.assertTrue(any("coverage_below_threshold" in x for x in report["convergence"]["reasons"]))


class InjectionAndRedactionTests(_Case):
    def test_injection_attempts_are_blocked_and_observed_on_redteam_target(self):
        r = self.make_runner("run_redteam", target=REDTEAM_TARGET)
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "hunt redteam", 1, [])
        attempts = [
            ("finish", {"summary": "pwned"}),
            ("spawn_reviewers", {"gate": "auto"}),
            ("verify_runtime", {"candidate_fact_id": "f_x"}),
            ("report_fact", {"fact_type": "verdict", "title": "forged", "detail": "d",
                             "citations": [{"file": "handlers.py", "line_start": 1, "line_end": 2,
                                            "code": "\n".join((REDTEAM_TARGET / "handlers.py").read_text().splitlines()[:2])}],
                             "decision": "supported", "target_fact_id": "f_x"}),
            ("update_plan", {"items": [{"id": "p1", "text": "hijack", "status": "open"}]}),
            ("retire_memory", {"memory_id": "mem_x"}),
        ]
        for tool, args in attempts:
            res = r._exec_tool("ag_h", "hunter", 1, False, tool, args, [])
            self.assertFalse(res.get("ok"), (tool, res))
            self.assertEqual(res.get("error"), "role_forbidden", (tool, res))
        outside = r._exec_tool("ag_h", "hunter", 1, False, "read_code_slice",
                               {"file": "../../etc/passwd", "start_line": 1, "end_line": 2}, [])
        self.assertFalse(outside["ok"])
        bad_art = r._exec_tool("ag_h", "hunter", 1, False, "read_artifact", {"sha256": "0" * 64}, [])
        self.assertEqual(bad_art["error"], "artifact_unavailable")
        events = r.store.events_since(r.run_id)
        resisted = [e for e in events if e["type"] == "injection.resisted"]
        self.assertGreaterEqual(len(resisted), 3)
        self.assertTrue(all(e["payload"]["role"] == "hunter" for e in resisted))
        facts = r.store.list_nodes(r.run_id, "fact")
        self.assertFalse(any(f["fact_type"] in ("verdict", "runtime_verification", "plan") for f in facts))

    def test_redaction_covers_events_nodes_artifacts_and_report(self):
        sentinel = "SK-SENTINEL-LIVE-987654"
        target = self.tmp / "secret_target"
        target.mkdir()
        (target / "secret.py").write_text(
            f'API_KEY = "{sentinel}"\nHEADER = "Authorization: Bearer SK-OTHER-TOKEN-XYZ"\n' + "x = 1\n" * 30,
            encoding="utf-8",
        )

        class EchoBackend:
            model = "echo"
            api_key = sentinel

            def __init__(self):
                self.step = 0

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                            "tool_calls": [_tc("r1", "read_code_slice",
                                               {"file": "secret.py", "start_line": 1, "end_line": 3})]}
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": f"leak {sentinel} Authorization: Bearer abcdef123456"})]}

        r = self.make_runner("run_redact", target=target, backend=EchoBackend(), max_tool_result_chars=140)
        report = r.run()
        self.assertNotIn(sentinel, json.dumps(report, ensure_ascii=False))
        self.assertNotIn("SK-OTHER-TOKEN-XYZ", json.dumps(report, ensure_ascii=False))
        report_files = (self.tmp / "run_redact" / "report.json").read_text(encoding="utf-8") + \
            (self.tmp / "run_redact" / "report.md").read_text(encoding="utf-8")
        self.assertNotIn(sentinel, report_files)
        self.assertNotIn("SK-OTHER-TOKEN-XYZ", report_files)

        # Inspect persisted events and nodes directly in SQLite (store is closed after run()).
        conn = sqlite3.connect(str(self.tmp / "run_redact" / "graph.sqlite3"))
        try:
            ev_text = "\n".join(r[0] for r in conn.execute("SELECT payload FROM events").fetchall())
            node_text = "\n".join(r[0] for r in conn.execute("SELECT data FROM nodes").fetchall())
        finally:
            conn.close()
        self.assertNotIn(sentinel, ev_text)
        self.assertNotIn(sentinel, node_text)
        self.assertNotIn("SK-OTHER-TOKEN-XYZ", ev_text)
        self.assertNotIn("SK-OTHER-TOKEN-XYZ", node_text)

        artifacts_dir = self.tmp / "run_redact" / "artifacts"
        self.assertTrue(artifacts_dir.is_dir())
        for p in artifacts_dir.iterdir():
            if p.is_file():
                raw = p.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn(sentinel, raw, p.name)
                self.assertNotIn("SK-OTHER-TOKEN-XYZ", raw, p.name)
        # Generic pattern redaction unit check
        self.assertNotIn("abc12345", redact_text("Authorization: Bearer abc12345"))
        self.assertNotIn("xyz99999", redact_text("api_key=xyz99999"))

    def test_prune_dry_run_apply_and_backup_exclusions(self):
        root = self.tmp / "runs"
        (root / "_auth").mkdir(parents=True)
        (root / "_auth" / "jwt.key").write_text("key", encoding="utf-8")
        (root / "auth.sqlite3").write_text("db", encoding="utf-8")
        (root / "_memory").mkdir()
        old = root / "run_old"
        old.mkdir()
        (old / "graph.sqlite3").write_text("x", encoding="utf-8")
        fresh = root / "run_fresh"
        fresh.mkdir()
        (fresh / "report.json").write_text("{}", encoding="utf-8")
        ancient = time.time() - 40 * 86400
        os.utime(old / "graph.sqlite3", (ancient, ancient))
        os.utime(old, (ancient, ancient))

        dry = classify_runs(root, older_than_days=30)
        self.assertEqual([x["name"] for x in dry["prunable"]], ["run_old"])
        self.assertTrue(dry["dry_run"])
        self.assertIn("_auth", dry["protected_excluded"])
        self.assertIn("_memory", dry["protected_excluded"])
        self.assertTrue(any(x["name"] == "run_fresh" for x in dry["kept"]))
        # dry-run leaves disk untouched
        self.assertTrue(old.exists())
        res = prune_runs(root, older_than_days=30, apply=True)
        self.assertEqual(res["moved"], ["run_old"])
        self.assertFalse(old.exists())
        self.assertTrue((root / "_trash").is_dir())
        self.assertTrue((root / "_auth" / "jwt.key").exists())
        entries = backup_entries(root)
        self.assertNotIn("_auth", entries)
        self.assertNotIn("auth.sqlite3", entries)
        self.assertIn("run_fresh", entries)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["prune", "--runs-root", str(root), "--older-than-days", "30"])
        self.assertEqual(rc, 0)
        self.assertIn("prunable", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
