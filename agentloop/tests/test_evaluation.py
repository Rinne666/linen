"""BM1/BM2: offline evaluation mapping tests + checked-in real-run fixtures."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from agentloop.cli import main as cli_main
from agentloop.evaluation import evaluate_report, load_suite, load_truth

REPO = Path(__file__).resolve().parents[2]
MICRO = REPO / "evaluations" / "2026-12-27" / "micro"
CAP_TRUTH = REPO / "examples" / "benchmark-capabilities" / "evaluator" / "truth.json"
FB_TRUTH = REPO / "examples" / "benchmark-file-boundaries" / "evaluator" / "truth.json"


def _cand(fid, file, ls, le, bucket="confirmed", title="t"):
    return {
        "fact_id": fid, "title": title, "severity": "high", "cwe": "CWE-0",
        "status": "confirmed" if bucket == "confirmed" else "unverified",
        "runtime_validated": False,
        "citations": [{"file": file, "line_start": ls, "line_end": le, "code": "x"}],
    }


class EvaluationMappingTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_truth(CAP_TRUTH)

    def test_truth_labels_carry_line_ranges(self):
        for lab in self.truth["labels"]:
            self.assertTrue(lab["line_ranges"], lab["id"])
        self.assertEqual(len(self.truth["labels"]), 8)

    def test_synthetic_tp_fp_fn_duplicate_and_out_of_scope(self):
        report = {
            "run_id": "run_synth", "status": "completed", "metrics": {"tokens": {"total": 123}, "wall_time_seconds": 9.5},
            "findings": {
                "confirmed": [
                    _cand("f_ok", "api.py", 8, 9, "confirmed"),          # matches case_001 (vulnerable)
                    _cand("f_bad", "api.py", 62, 64, "confirmed"),       # matches case_008 (safe control) -> FP
                    _cand("f_oos", "other.py", 1, 2, "confirmed"),       # matches nothing -> out-of-scope
                ],
                "unverified_candidates": [
                    _cand("f_dup", "api.py", 7, 8, "unverified_candidates"),  # duplicate of case_001
                ],
                "rejected": [],
                "needs_validation": [],
            },
        }
        ev = evaluate_report(report, self.truth)
        s = ev["summary"]
        # case_001 TP; the other three positive cases are FN; case_008 FP; remaining safe cases TN.
        self.assertEqual(ev["cases"]["case_001"]["outcome"], "tp")
        self.assertEqual(ev["cases"]["case_003"]["outcome"], "fn")
        self.assertEqual(ev["cases"]["case_008"]["outcome"], "fp")
        self.assertEqual(ev["cases"]["case_002"]["outcome"], "tn")
        self.assertEqual(s["tp_cases"], 1)
        self.assertEqual(s["fn_cases"], 3)
        self.assertEqual(s["fp_cases"], 1)
        self.assertEqual(s["tn_cases"], 3)
        self.assertEqual(s["confirmed_total"], 3)
        self.assertEqual(s["confirmed_true_positives"], 1)
        self.assertEqual(s["confirmed_false_positives"], 1)
        self.assertEqual(s["confirmed_out_of_scope"], 1)
        self.assertEqual(s["duplicate_candidates"], 1)
        self.assertEqual(s["duplicate_groups"][0]["label"], "case_001")
        self.assertEqual(s["tokens"], {"total": 123})
        self.assertEqual(s["wall_time_seconds"], 9.5)

    def test_safe_control_cited_as_contrast_evidence_is_not_a_false_positive(self):
        # Confirmed finding on case_005 also cites case_006's correct price check as contrast.
        report = {"run_id": "run_contrast", "findings": {"confirmed": [
            _cand("f_c5", "api.py", 34, 36, "confirmed"),
        ]}}
        # Extend the same candidate's citations with the safe-control range 40-45.
        report["findings"]["confirmed"][0]["citations"].append(
            {"file": "api.py", "line_start": 41, "line_end": 43, "code": "x"})
        ev = evaluate_report(report, self.truth)
        self.assertEqual(ev["cases"]["case_005"]["outcome"], "tp")
        self.assertEqual(ev["cases"]["case_006"]["outcome"], "tn")
        self.assertEqual(ev["cases"]["case_006"]["confirmed_fact_ids"], [])
        self.assertEqual(ev["cases"]["case_006"]["cross_referenced_fact_ids"], ["f_c5"])
        self.assertEqual(ev["summary"]["fp_cases"], 0)
        self.assertEqual(ev["summary"]["tp_cases"], 1)
        # A candidate whose ONLY locus is the safe control is still a real FP.
        pure_fp = {"run_id": "run_fp", "findings": {"confirmed": [_cand("f_only_safe", "api.py", 62, 64)]}}
        ev2 = evaluate_report(pure_fp, self.truth)
        self.assertEqual(ev2["cases"]["case_008"]["outcome"], "fp")
        self.assertEqual(ev2["summary"]["fp_cases"], 1)

    def test_files_restrict_matching_to_code_targets(self):
        # A README citation must never map a candidate onto case_001's api.py range.
        report = {"run_id": "r", "findings": {"confirmed": [_cand("f_doc", "README.md", 8, 9)]}}
        ev = evaluate_report(report, self.truth)
        self.assertEqual(ev["summary"]["confirmed_out_of_scope"], 1)
        self.assertEqual(ev["cases"]["case_001"]["outcome"], "fn")

    def test_checked_in_real_run_fixtures_score_as_recorded(self):
        cap_ev = evaluate_report(json.loads((MICRO / "capabilities" / "report.json").read_text()),
                                 load_truth(CAP_TRUTH))
        self.assertEqual(cap_ev["summary"]["tp_cases"], 4)
        self.assertEqual(cap_ev["summary"]["positives_total"], 4)
        self.assertEqual(cap_ev["summary"]["fp_cases"], 0)
        self.assertEqual(cap_ev["summary"]["duplicate_candidates"], 0)
        fb_ev = evaluate_report(json.loads((MICRO / "file-boundaries" / "report.json").read_text()),
                                load_truth(FB_TRUTH))
        self.assertEqual(fb_ev["summary"]["tp_cases"], 1)
        self.assertEqual(fb_ev["summary"]["positives_total"], 1)
        self.assertEqual(fb_ev["summary"]["fp_cases"], 0)
        self.assertEqual(fb_ev["summary"]["duplicate_candidates"], 1)
        self.assertEqual(fb_ev["summary"]["duplicate_groups"][0]["label"], "file_001")
        self.assertEqual(fb_ev["summary"]["status"], "completed_with_residuals")

    def test_suite_file_is_valid_and_targets_exist(self):
        suite = load_suite(REPO / "agentloop" / "benchmarks" / "micro.json")
        self.assertEqual([t["label"] for t in suite["targets"]], ["file-boundaries", "capabilities", "benchmark-extended"])
        for t in suite["targets"]:
            self.assertTrue((REPO / t["target"]).is_dir(), t["target"])
            self.assertTrue((REPO / t["truth"]).is_file(), t["truth"])


class ScoreCliTests(unittest.TestCase):
    def test_cli_score_writes_eval_and_prints_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "eval.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["score", "--report", str(MICRO / "capabilities" / "report.json"),
                               "--truth", str(CAP_TRUTH), "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.is_file())
            ev = json.loads(out.read_text())
            self.assertEqual(ev["schema_version"], "agentloop-eval-v1")
            self.assertEqual(ev["summary"]["tp_cases"], 4)
            self.assertIn("TP=4/4", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
