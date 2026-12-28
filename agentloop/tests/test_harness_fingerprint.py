"""HR6: every run records harness/prompt/tool-schema/config fingerprints in ledger and report."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from agentloop.graph import GraphStore
from agentloop.runtime import (
    HARNESS_VERSION, RunConfig, AgentLoopRunner, build_tool_schemas, apply_tool_overrides,
    harness_fingerprint,
)
from tests.scripted_backend import ScriptedBackend

SAMPLE_TARGET = Path(__file__).resolve().parent.parent / "examples" / "sample_target"


class HarnessFingerprintTests(unittest.TestCase):
    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def _runner(self, run_id="run_fp", **cfg):
        r = AgentLoopRunner(
            run_id, "fingerprint test", SAMPLE_TARGET, self.tmp / run_id,
            backend_name="scripted", backend=ScriptedBackend(), config=cfg,
        )
        r.prepare()
        self.addCleanup(r.store.close)
        return r

    def test_prepare_records_fingerprint_in_ledger_and_report(self):
        r = self._runner()
        stored = r.store.get_run(r.run_id)
        h = stored["harness"]
        self.assertEqual(h["harness_version"], HARNESS_VERSION)
        for k in ("prompt_sha", "tool_schema_sha", "config_sha", "tool_overrides_sha"):
            self.assertEqual(len(h[k]), 64, k)
            int(h[k], 16)  # hex digest
        # run.created event carries the same fingerprint for offline replay/audit
        created = next(ev for ev in r.store.events_since(r.run_id, 0) if ev["type"] == "run.created")
        self.assertEqual(created["payload"]["harness"], h)
        report = r.run()
        self.assertEqual(report["harness"], h)

    def test_fingerprint_changes_with_config_and_tool_overrides(self):
        base = harness_fingerprint(RunConfig(), {})
        other_cfg = harness_fingerprint(RunConfig(max_agents=17), {})
        self.assertEqual(base["prompt_sha"], other_cfg["prompt_sha"])
        self.assertNotEqual(base["config_sha"], other_cfg["config_sha"])
        # Overrides change only the tool-schema digest (description is model-facing)
        overrides = {"list_files": {"description": "override description", "params": {}}}
        ov = harness_fingerprint(RunConfig(), overrides)
        self.assertEqual(base["prompt_sha"], ov["prompt_sha"])
        self.assertNotEqual(base["tool_schema_sha"], ov["tool_schema_sha"])
        self.assertNotEqual(base["tool_overrides_sha"], ov["tool_overrides_sha"])
        # Effective schemas for the lead role actually differ under override
        raw = build_tool_schemas("lead", 0, True, RunConfig().max_depth, True)
        eff = apply_tool_overrides(raw, overrides)
        self.assertNotEqual(raw, eff)

    def test_old_ledger_without_harness_column_migrates(self):
        db = self.tmp / "old.sqlite3"
        conn = sqlite3.connect(db)
        conn.executescript(
            """
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY, goal TEXT NOT NULL, target_dir TEXT NOT NULL,
                snapshot_dir TEXT NOT NULL, source_digest TEXT NOT NULL, manifest_json TEXT NOT NULL,
                backend TEXT NOT NULL, model TEXT NOT NULL, status TEXT NOT NULL, stop_reason TEXT,
                created_at REAL NOT NULL, updated_at REAL NOT NULL, finished_at REAL,
                config_json TEXT NOT NULL, report_json TEXT
            );
            INSERT INTO runs VALUES ('run_old','g','t','s','d','{}','scripted','m','completed',NULL,1,1,2,'{}',NULL);
            """
        )
        conn.commit()
        conn.close()
        store = GraphStore(db)
        try:
            row = store.get_run("run_old")
            self.assertEqual(row["harness"], {})
            cols = {r[1] for r in store._conn.execute("PRAGMA table_info(runs)").fetchall()}
            self.assertIn("harness_json", cols)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
