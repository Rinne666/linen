"""Coverage ledger build/validation tests (six-phase audit; offline, no model calls)."""
from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request

from agentloop.cli import main as cli_main
from agentloop.coverage_ledger import (
    LEDGER_FILENAME,
    build_coverage_ledger,
    validate_coverage_ledger,
    validate_ledger_against_run,
)
from agentloop.graph import GraphStore
from agentloop.runtime import AgentLoopRunner
from agentloop.server import create_server
from tests.scripted_backend import ScriptedBackend

HERE = Path(__file__).resolve().parent
SAMPLE_TARGET = HERE.parent / "examples" / "sample_target"
MANIFEST = {
    "app.py": {"sha256": "a" * 64, "bytes": 120, "lines": 20},
    "lib/util.py": {"sha256": "b" * 64, "bytes": 80, "lines": 12},
    "README.md": {"sha256": "c" * 64, "bytes": 40, "lines": 2},
}


def _write_ledger_fixture(tmp: Path):
    store = GraphStore(tmp / "graph.sqlite3")
    store.create_run(
        "r1", "goal", "/tmp/src", "/tmp/snap", "digest", MANIFEST,
        "openai", "m", {"require_record_review": True}, "ag_lead",
    )
    store.spawn_agent("r1", "ag_h1", "ag_lead", "hunter", "hunt", 1, [])
    return store


def _candidate(store, author, title, citations):
    node, _ = store.add_fact(
        "r1", author, "candidate", title, "detail " + title, citations,
        {"severity": "high", "cwe": "CWE-89"},
    )
    return node["id"]


def _codes(validation: dict) -> set[str]:
    return {e.get("code") for e in validation.get("errors") or []}


class CoverageLedgerBuildTests(unittest.TestCase):
    def test_build_clean_ledger_tracks_read_grep_unread_and_claims(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = _write_ledger_fixture(tmp)
            try:
                store.record_file_access("r1", "ag_h1", ["app.py"], "read")
                store.record_file_access("r1", "ag_h1", ["lib/util.py"], "grep")
                cid = _candidate(store, "ag_h1", "SQL injection in query", [
                    {"file": "app.py", "line_start": 3, "line_end": 4, "code": "x"},
                ])
                store.add_fact(
                    "r1", "ag_h1", "coverage_unit", "猎查覆盖账本", "精读 app.py", [],
                    {"coverage_id": "ag_h1", "reviewed_paths": ["app.py"], "disposition": "covered"},
                )
                ledger = build_coverage_ledger(store, "r1")
                s = ledger["summary"]
                self.assertEqual(s["code_files_total"], 2)  # README.md is not code
                self.assertEqual(s["read_files"], 1)
                self.assertEqual(s["grep_only_files"], 1)
                self.assertEqual(s["unread_files"], 0)
                self.assertEqual(s["coverage_pct"], 50.0)
                self.assertEqual(s["hunter_claims"], 1)
                self.assertEqual(s["unsupported_claims"], 0)
                self.assertEqual(s["gap_count"], 1)
                self.assertFalse(s["complete"])
                self.assertTrue(s["valid"])
                self.assertTrue(ledger["validation"]["valid"])
                self.assertEqual(ledger["validation"]["errors"], [])
                units = {u["path"]: u for u in ledger["units"]}
                self.assertEqual(units["app.py"]["status"], "read")
                self.assertEqual(units["app.py"]["read_by"], ["ag_h1"])
                self.assertIn(cid, units["app.py"]["candidate_fact_ids"])
                self.assertEqual(units["lib/util.py"]["status"], "grep_only")
                self.assertEqual([(g["code"], g["path"]) for g in ledger["gaps"]],
                                 [("grep_only_file", "lib/util.py")])

                # Reading the remaining code file marks the ledger complete.
                store.record_file_access("r1", "ag_h1", ["lib/util.py"], "read")
                ledger2 = build_coverage_ledger(store, "r1")
                self.assertTrue(ledger2["summary"]["complete"])
                self.assertEqual(ledger2["summary"]["coverage_pct"], 100.0)
                self.assertEqual(ledger2["gaps"], [])
                self.assertTrue(validate_coverage_ledger(
                    ledger2, manifest=MANIFEST, actual_access=store.file_access_map("r1"),
                )["valid"])
            finally:
                store.close()

    def test_build_flags_unsupported_claim_bad_citation_and_missing_citations(self):
        with tempfile.TemporaryDirectory() as td:
            store = _write_ledger_fixture(Path(td))
            try:
                store.record_file_access("r1", "ag_h1", ["lib/util.py"], "read")
                # Claiming a path the author never read with read_code_slice.
                store.add_fact(
                    "r1", "ag_h1", "coverage_unit", "夸大覆盖", "声明读过 app.py", [],
                    {"coverage_id": "ag_h1", "reviewed_paths": ["app.py"]},
                )
                _candidate(store, "ag_h1", "Out of range", [
                    {"file": "app.py", "line_start": 1, "line_end": 99, "code": "x"},
                ])
                _candidate(store, "ag_h1", "Ghost file", [
                    {"file": "ghost.py", "line_start": 1, "line_end": 2, "code": "x"},
                ])
                _candidate(store, "ag_h1", "Unread citation", [
                    {"file": "app.py", "line_start": 2, "line_end": 3, "code": "x"},
                ])
                store.add_fact("r1", "ag_h1", "candidate", "No citations", "detail", [], {"severity": "low"})
                ledger = build_coverage_ledger(store, "r1")
                self.assertFalse(ledger["validation"]["valid"])
                codes = _codes(ledger["validation"])
                self.assertIn("claim_unsupported", codes)
                self.assertIn("citation_range_invalid", codes)
                self.assertIn("citation_file_missing", codes)
                self.assertIn("candidate_missing_citations", codes)
                self.assertEqual(ledger["summary"]["unsupported_claims"], 1)
                self.assertGreaterEqual(ledger["summary"]["error_count"], 4)
                warn_codes = {w.get("code") for w in ledger["validation"].get("warnings") or []}
                self.assertIn("citation_file_unread", warn_codes)
            finally:
                store.close()


class CoverageLedgerValidatorTests(unittest.TestCase):
    def _clean(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        store = _write_ledger_fixture(Path(td.name))
        self.addCleanup(store.close)
        store.record_file_access("r1", "ag_h1", ["app.py"], "read")
        _candidate(store, "ag_h1", "SQL injection in query", [
            {"file": "app.py", "line_start": 3, "line_end": 4, "code": "x"},
        ])
        store.add_fact(
            "r1", "ag_h1", "coverage_unit", "猎查覆盖账本", "精读 app.py", [],
            {"coverage_id": "ag_h1", "reviewed_paths": ["app.py"]},
        )
        ledger = build_coverage_ledger(store, "r1")
        self.assertTrue(ledger["validation"]["valid"])
        return store, ledger

    def _tamper_codes(self, ledger, mutate, *, with_access=True, store=None):
        data = copy.deepcopy(ledger)
        mutate(data)
        access = store.file_access_map("r1") if (with_access and store is not None) else None
        return _codes(validate_coverage_ledger(data, manifest=MANIFEST, actual_access=access))

    def test_structural_tamper_cases_are_detected(self):
        store, ledger = self._clean()

        def bad_schema(d): d["schema_version"] = "x"
        def dup_unit(d): d["units"].append(copy.deepcopy(d["units"][0]))
        def unknown_unit(d):
            d["units"].append({
                "coverage_id": "evil.py", "path": "evil.py", "lines": 1, "status": "unread",
                "read_by": [], "grep_by": [], "candidate_fact_ids": [], "citation_count": 0,
            })
        def missing_unit(d):
            d["units"] = [u for u in d["units"] if u["path"] != "lib/util.py"]
        def bad_summary(d): d["summary"]["read_files"] = 99
        def lie_read(d):
            u = next(x for x in d["units"] if x["path"] == "lib/util.py")
            u.update({"status": "read", "read_by": ["ag_h1"]})

        self.assertIn("invalid_schema", self._tamper_codes(ledger, bad_schema))
        self.assertIn("duplicate_unit", self._tamper_codes(ledger, dup_unit))
        self.assertIn("manifest_file_unknown", self._tamper_codes(ledger, unknown_unit))
        self.assertIn("manifest_file_missing", self._tamper_codes(ledger, missing_unit))
        self.assertIn("summary_mismatch", self._tamper_codes(ledger, bad_summary))
        codes = self._tamper_codes(ledger, lie_read, store=store)
        self.assertIn("status_mismatch", codes)
        self.assertIn("access_attribution_mismatch", codes)

    def test_validate_against_run_detects_stale_or_modified_ledger(self):
        store, ledger = self._clean()
        ok = validate_ledger_against_run(ledger, store, "r1")
        self.assertTrue(ok["valid"], ok)

        no_claims = copy.deepcopy(ledger)
        no_claims["hunter_claims"] = []
        res = validate_ledger_against_run(no_claims, store, "r1")
        self.assertFalse(res["valid"])
        self.assertIn("ledger_claims_mismatch", _codes(res))

        no_cands = copy.deepcopy(ledger)
        no_cands["candidate_checks"] = []
        res2 = validate_ledger_against_run(no_cands, store, "r1")
        self.assertFalse(res2["valid"])
        self.assertIn("ledger_candidates_mismatch", _codes(res2))

        lie = copy.deepcopy(ledger)
        u = next(x for x in lie["units"] if x["path"] == "lib/util.py")
        u.update({"status": "read", "read_by": ["ag_h1"]})
        res3 = validate_ledger_against_run(lie, store, "r1")
        self.assertFalse(res3["valid"])
        codes = _codes(res3)
        self.assertIn("status_mismatch", codes)
        self.assertIn("ledger_units_mismatch", codes)

    def test_malformed_ledger_never_raises(self):
        res = validate_coverage_ledger("not-a-dict")
        self.assertFalse(res["valid"])
        self.assertEqual(res["errors"][0]["code"], "invalid_ledger")
        res2 = validate_coverage_ledger({"schema_version": "x"})
        self.assertFalse(res2["valid"])


class CoverageLedgerRuntimeTests(unittest.TestCase):
    def test_coverage_status_exposes_ledger_and_invalid_ledger_blocks_finish(self):
        with tempfile.TemporaryDirectory() as td:
            r = AgentLoopRunner(
                "run_cl_gate", "goal", SAMPLE_TARGET, Path(td) / "run_cl_gate",
                backend_name="scripted", backend=ScriptedBackend(),
                config={"require_independent_verification": False},
            )
            r.prepare()
            try:
                live = r._tool_coverage_status()
                self.assertTrue(live["ledger"]["valid"])
                self.assertFalse(live["ledger"]["complete"])
                self.assertEqual(live["ledger"]["error_count"], 0)
                self.assertIn("unread_code_files", live)

                # Direct store tampering fixture: citation line range beyond manifest lines.
                r.store.add_fact(
                    r.run_id, r.lead_agent_id, "candidate", "bad citation", "detail",
                    [{"file": "app.py", "line_start": 1, "line_end": 99999, "code": "x"}],
                    {"severity": "high"},
                )
                bad = r._tool_coverage_status()
                self.assertFalse(bad["ledger"]["valid"])
                self.assertIn("citation_range_invalid", {e["code"] for e in bad["ledger"]["errors"]})
                refused = r._exec_finish(r.lead_agent_id, "done", residual_risk=False)
                self.assertFalse(refused["accepted"])
                self.assertEqual(refused["error"], "coverage_ledger_invalid")
                self.assertIn("coverage_ledger", refused)
                # Explicit residual_risk can still disclose and close the run.
                disclosed = r._exec_finish(r.lead_agent_id, "done", residual_risk=True)
                self.assertTrue(disclosed["accepted"])
                self.assertFalse(disclosed["coverage_ledger"]["valid"])
            finally:
                r.store.close()

    def test_full_scripted_run_writes_ledger_and_http_endpoint_report_expose_it(self):
        with tempfile.TemporaryDirectory() as td:
            runs_root = Path(td) / "runs"
            httpd = create_server(
                "127.0.0.1", 0, runs_root=runs_root, default_target=SAMPLE_TARGET,
                auth_enabled=False, backend_factory=lambda *a, **k: ScriptedBackend(),
            )
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{httpd.server_address[1]}"
            try:
                req = urllib.request.Request(
                    base + "/api/runs",
                    data=json.dumps({"backend": "openai", "step_delay_ms": 0}).encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    rid = json.loads(resp.read().decode("utf-8"))["run_id"]
                deadline = time.time() + 90
                status = ""
                while time.time() < deadline:
                    with urllib.request.urlopen(base + f"/api/runs/{rid}/process", timeout=10) as resp:
                        proc = json.loads(resp.read().decode("utf-8"))
                    status = ((proc.get("auditProcess") or {}).get("run_status")) or ""
                    if status not in ("running", "in_progress"):
                        break
                    time.sleep(0.2)
                self.assertNotIn(status, ("running", "in_progress"))

                with urllib.request.urlopen(base + f"/api/runs/{rid}/coverage-ledger", timeout=10) as resp:
                    ledger = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(ledger["schema_version"], "agentloop.coverage-ledger.v1")
                self.assertTrue(ledger["validation"]["valid"], ledger["validation"]["errors"])
                self.assertGreater(ledger["summary"]["code_files_total"], 0)
                self.assertTrue(ledger["stored"]["present"])
                self.assertTrue(ledger["stored"]["valid"], ledger["stored"])

                ledger_path = runs_root / rid / LEDGER_FILENAME
                self.assertTrue(ledger_path.is_file())
                stored = json.loads(ledger_path.read_text(encoding="utf-8"))
                self.assertTrue(stored["validation"]["valid"])

                with urllib.request.urlopen(base + f"/api/runs/{rid}/report", timeout=10) as resp:
                    rep = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(rep["coverage_ledger"]["valid"])
                self.assertTrue(rep["metrics"]["coverage"]["ledger_valid"])
                self.assertIn("覆盖账本校验：通过", rep["markdown"])
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_cli_build_and_validate_file(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        runs_root = tmp / "runs"
        (runs_root / "r1").mkdir(parents=True)
        store = _write_ledger_fixture(runs_root / "r1")
        self.addCleanup(store.close)
        store.record_file_access("r1", "ag_h1", ["app.py"], "read")
        _candidate(store, "ag_h1", "SQL injection in query", [
            {"file": "app.py", "line_start": 3, "line_end": 4, "code": "x"},
        ])
        store.add_fact(
            "r1", "ag_h1", "coverage_unit", "猎查覆盖账本", "精读 app.py", [],
            {"coverage_id": "ag_h1", "reviewed_paths": ["app.py"]},
        )

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["coverage-ledger", "--run-id", "r1", "--runs-root", str(runs_root), "--json"])
        self.assertEqual(rc, 0, buf.getvalue())
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["validation"]["valid"])

        ledger_path = tmp / "ledger.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc_out = cli_main([
                "coverage-ledger", "--run-id", "r1", "--runs-root", str(runs_root),
                "--out", str(ledger_path),
            ])
        self.assertEqual(rc_out, 0)
        self.assertTrue(ledger_path.is_file())

        with contextlib.redirect_stdout(io.StringIO()):
            rc_file = cli_main(["coverage-ledger", "--ledger", str(ledger_path), "--json"])
        self.assertEqual(rc_file, 0)

        with contextlib.redirect_stdout(io.StringIO()):
            rc_against = cli_main([
                "coverage-ledger", "--ledger", str(ledger_path), "--run-id", "r1",
                "--runs-root", str(runs_root), "--json",
            ])
        self.assertEqual(rc_against, 0)

        data = json.loads(ledger_path.read_text(encoding="utf-8"))
        data["summary"]["read_files"] = 99
        ledger_path.write_text(json.dumps(data), encoding="utf-8")
        buf_bad = io.StringIO()
        with contextlib.redirect_stdout(buf_bad):
            rc_bad = cli_main(["coverage-ledger", "--ledger", str(ledger_path), "--json"])
        self.assertEqual(rc_bad, 1)
        self.assertIn("summary_mismatch", buf_bad.getvalue())

        # Tamper the claims against the live run: works when validated with run evidence.
        data2 = json.loads(json.dumps(payload))
        data2["hunter_claims"] = []
        bad_run = tmp / "ledger_bad_run.json"
        bad_run.write_text(json.dumps(data2), encoding="utf-8")
        buf_run = io.StringIO()
        with contextlib.redirect_stdout(buf_run):
            rc_bad_run = cli_main([
                "coverage-ledger", "--ledger", str(bad_run), "--run-id", "r1",
                "--runs-root", str(runs_root), "--json",
            ])
        self.assertEqual(rc_bad_run, 1)
        self.assertIn("ledger_claims_mismatch", buf_run.getvalue())


if __name__ == "__main__":
    unittest.main()
