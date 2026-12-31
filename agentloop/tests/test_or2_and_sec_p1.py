"""P1 batch 6: OR2 non-blocking spawn/wait, SEC5 sandbox depth, SEC8 auth/deploy hardening."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from agentloop.auth import AuthError, AuthManager
from agentloop.runtime import AgentLoopRunner
from agentloop.sandbox import SandboxPolicy
from agentloop.sandbox.docker import build_docker_command
from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"


def _cite(start: int = 13, end: int = 14) -> dict:
    lines = (SAMPLE_TARGET / "app.py").read_text(encoding="utf-8").splitlines()
    return {"file": "app.py", "line_start": start, "line_end": end, "code": "\n".join(lines[start - 1:end])}


def _tc(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "name": name, "arguments": arguments}


def _http(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, dict(exc.headers.items()), json.loads(raw or "{}")


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def make_runner(self, run_id: str, backend=None, **cfg):
        cfg.setdefault("require_phase_obligations", False)
        r = AgentLoopRunner(
            run_id, "or2/sec test", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="fake" if backend is not None else "scripted",
            backend=backend or ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        self.addCleanup(r.close_memory)
        return r


class NonBlockingSpawnTests(_Case):
    def _instrument(self, r, sub_sleep: float = 0.25):
        orig_loop = r._run_agent_loop
        calls = []

        def wrapped(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root):
            calls.append((agent_id, role, is_root))
            if is_root:
                return orig_loop(agent_id, role, mission, depth, parent_id, context_fact_ids, is_root)
            time.sleep(sub_sleep)
            r.store.finish_agent(r.run_id, agent_id, "completed", summary=f"{role} async done")
            return {"ok": True, "agent_id": agent_id, "role": role, "state": "completed",
                    "summary": f"{role} async done", "fact_ids": [], "suggested_followups": []}

        r._run_agent_loop = wrapped  # type: ignore[method-assign]
        return calls

    def test_spawn_async_returns_handles_and_wait_collects_results(self):
        class Lead:
            model = "or2"

            def __init__(self):
                self.step = 0
                self.times = []
                self.spawn_payload = None
                self.wait_payload = None

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                self.times.append(time.monotonic())
                if self.step == 1:
                    time.sleep(0.05)  # small lead work before issuing spawn
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1}, "tool_calls": [
                        _tc("s1", "spawn_subagents", {"sync": False, "tasks": [
                            {"role": "hunter", "mission": "async slow hunt A"},
                            {"role": "hunter", "mission": "async slow hunt B"},
                        ]}),
                    ]}
                if self.step == 2:
                    from agentloop.harness import unwrap_untrusted_output
                    tm = [m for m in messages if m.get("role") == "tool"][-1]
                    self.spawn_payload = json.loads(unwrap_untrusted_output(tm["content"]))
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                            "tool_calls": [_tc("w1", "wait_subagents", {"timeout_seconds": 5})]}
                from agentloop.harness import unwrap_untrusted_output
                tm = [m for m in messages if m.get("role") == "tool"][-1]
                self.wait_payload = json.loads(unwrap_untrusted_output(tm["content"]))
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "async done"})]}

        backend = Lead()
        r = self.make_runner("run_or2_async", backend=backend, max_depth=2, max_agents=10)
        self._instrument(r, sub_sleep=0.3)
        out = r._run_agent_loop(r.lead_agent_id, "lead", "async", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        self.assertEqual(backend.spawn_payload["async"], True)
        self.assertEqual(backend.spawn_payload["spawned"], 2)
        self.assertTrue(all(r["state"] == "running" for r in backend.spawn_payload["results"]))
        handles = [x["agent_id"] for x in backend.spawn_payload["results"]]
        self.assertEqual(len(handles), 2)
        # spawn tool returned immediately: next model call happened well before 0.3s subagents finished
        self.assertLess(backend.times[1] - backend.times[0], 0.2)
        # wait collected both reports (order not important, but all completed with summaries)
        self.assertEqual(backend.wait_payload["completed"], 2)
        self.assertEqual(backend.wait_payload["pending"], [])
        self.assertEqual({x["agent_id"] for x in backend.wait_payload["results"]}, set(handles))
        self.assertTrue(all(x["state"] == "completed" for x in backend.wait_payload["results"]))
        events = r.store.events_since(r.run_id)
        self.assertTrue(any(e["type"] == "agent.finished" for e in events))

    def test_sync_mode_still_blocks_and_returns_reports(self):
        class SyncLead:
            model = "or2-sync"

            def __init__(self):
                self.step = 0
                self.payload = None
                self.t1 = None
                self.t2 = None

            def chat(self, messages, tools, timeout, max_tokens=8192, allow_tools=True):
                self.step += 1
                if self.step == 1:
                    self.t1 = time.monotonic()
                    return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1}, "tool_calls": [
                        _tc("s1", "spawn_subagents", {"tasks": [
                            {"role": "hunter", "mission": "sync hunt A"}]}),
                    ]}
                if self.step == 2:
                    self.t2 = time.monotonic()
                    from agentloop.harness import unwrap_untrusted_output
                    tm = [m for m in messages if m.get("role") == "tool"][-1]
                    self.payload = json.loads(unwrap_untrusted_output(tm["content"]))
                return {"content": "", "finish_reason": "tool_calls", "usage": {"total": 1},
                        "tool_calls": [_tc("f1", "finish", {"summary": "sync done"})]}

        backend = SyncLead()
        r = self.make_runner("run_or2_sync", backend=backend, max_depth=2, max_agents=10)
        self._instrument(r, sub_sleep=0.25)
        out = r._run_agent_loop(r.lead_agent_id, "lead", "sync", 0, None, [], True)
        self.assertTrue(out["ok"], out)
        self.assertGreaterEqual(backend.t2 - backend.t1, 0.2)
        self.assertFalse(backend.payload.get("async", False))
        self.assertEqual(backend.payload["results"][0]["state"], "completed")
        self.assertIn("async done", backend.payload["results"][0]["summary"])

    def test_wait_subagents_is_lead_only(self):
        r = self.make_runner("run_or2_perm")
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "h", 1, [])
        denied = r._exec_tool("ag_h", "hunter", 1, False, "wait_subagents", {}, [])
        self.assertEqual(denied["error"], "role_forbidden")


class SandboxHardeningTests(_Case):
    def test_docker_command_has_ipc_none(self):
        policy = SandboxPolicy()
        cmd = build_docker_command(
            policy, docker_bin="docker", snapshot_dir=Path("/tmp/snap"), workspace_dir=Path("/tmp/work"),
            argv=["python3", "poc.py"], container_name="agentloop-sbx-test",
        )
        self.assertIn("--ipc=none", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)

    def test_verify_runtime_attempts_per_candidate_are_bounded(self):
        r = self.make_runner("run_attempts", require_record_review=False, max_runtime_attempts_per_candidate=1)
        r.store.spawn_agent(r.run_id, "ag_h", r.lead_agent_id, "hunter", "h", 1, [])
        cand = r._tool_report_fact("ag_h", "hunter", {
            "fact_type": "candidate", "title": "SQLi", "detail": "d", "citations": [_cite()],
            "severity": "high", "cwe": "CWE-89",
        }, [])
        self.assertTrue(cand["ok"], cand)
        r.store.spawn_agent(r.run_id, "ag_v", r.lead_agent_id, "verifier", "v", 1, [cand["fact_id"]])
        verdict = r._tool_report_fact("ag_v", "verifier", {
            "fact_type": "verdict", "title": "supported", "detail": "ok", "citations": [_cite()],
            "decision": "supported", "target_fact_id": cand["fact_id"],
        }, [])
        self.assertTrue(verdict["ok"], verdict)
        r.store.spawn_agent(r.run_id, "ag_rp", r.lead_agent_id, "reproducer", "rp", 1, [cand["fact_id"]])
        r.store.add_fact(
            r.run_id, "ag_rp", "runtime_verification", "prior attempt", "validated",
            [_cite()], {"target_fact_id": cand["fact_id"], "runtime_validated": True, "verdict": "validated"},
        )
        out = r._exec_tool("ag_rp", "reproducer", 1, False, "verify_runtime",
                           {"candidate_fact_id": cand["fact_id"]}, [])
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "runtime_attempts_exhausted")


class AuthDeployHardeningTests(_Case):
    def test_non_loopback_bind_requires_auth_or_explicit_flag(self):
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", port=0, runs_root=self.tmp, default_target=SAMPLE_TARGET, auth_enabled=False)
        srv = create_server(host="127.0.0.1", port=0, runs_root=self.tmp, default_target=SAMPLE_TARGET,
                            auth_enabled=False, allow_insecure_bind=True)
        srv.server_close()

    def test_persistent_login_failures_sessions_and_revoke_all(self):
        mgr = AuthManager(self.tmp, enabled=True)
        mgr.init_password(mgr.setup_token(), "correct-horse-9")
        tok1 = mgr.login("correct-horse-9", ip="10.0.0.1")["token"]
        self.assertEqual(len(mgr.list_sessions()), 1)
        # Restart: sessions survive, failures persist across restarts.
        mgr2 = AuthManager(self.tmp, enabled=True)
        self.assertIsNotNone(mgr2.verify_token(tok1))
        self.assertEqual(len(mgr2.list_sessions()), 1)
        for _ in range(5):
            with self.assertRaises(AuthError) as cm:
                mgr2.login("bad-password", ip="10.9.9.9")
            self.assertEqual(cm.exception.status, 401)
        with self.assertRaises(AuthError) as cm:
            mgr2.login("bad-password", ip="10.9.9.9")
        self.assertEqual(cm.exception.status, 429)
        mgr3 = AuthManager(self.tmp, enabled=True)
        with self.assertRaises(AuthError) as cm:
            mgr3.login("correct-horse-9", ip="10.9.9.9")
        self.assertEqual(cm.exception.status, 429, "failure counter must survive restart")
        # Other IP unaffected
        tok2 = mgr3.login("correct-horse-9", ip="10.0.0.2")["token"]
        self.assertEqual(len(mgr3.list_sessions()), 2)
        res = mgr3.revoke_all()
        self.assertEqual(res["revoked"], 2)
        self.assertIsNone(mgr3.verify_token(tok1))
        self.assertIsNone(mgr3.verify_token(tok2))
        self.assertEqual(mgr3.list_sessions(), [])

    def test_http_secure_cookie_sessions_revoke_and_write_rate_limit(self):
        os.environ["AGENTLOOP_COOKIE_SECURE"] = "1"
        self.addCleanup(lambda: os.environ.pop("AGENTLOOP_COOKIE_SECURE", None))
        srv = create_server(port=0, runs_root=self.tmp, default_target=SAMPLE_TARGET,
                            auth_enabled=True, skills_root=self.tmp / "skills")
        port = srv.server_address[1]
        srv.auth.init_password(srv.auth.setup_token(), "correct-horse-9")
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            code, headers, body = _http(f"{base}/api/auth/login", "POST", {"password": "correct-horse-9"})
            self.assertEqual(code, 200, body)
            cookie = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
            self.assertIn("Secure", cookie)
            token = body["token"]
            code, _, data = _http(f"{base}/api/auth/sessions", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(code, 200, data)
            self.assertEqual(len(data["sessions"]), 1)
            code, _, data = _http(f"{base}/api/auth/revoke-all", "POST", {}, headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(code, 200, data)
            code, _, data = _http(f"{base}/api/auth/sessions", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(code, 401, data)

            # Write rate limit on non-login mutations (env configured small for this test).
            os.environ["AGENTLOOP_WRITE_RATE_PER_MIN"] = "2"
            self.addCleanup(lambda: os.environ.pop("AGENTLOOP_WRITE_RATE_PER_MIN", None))
            codes = []
            for _ in range(3):
                c, _, _ = _http(f"{base}/api/projects", "POST", {"name": "x"})
                codes.append(c)
            self.assertEqual(codes[2], 429, codes)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
