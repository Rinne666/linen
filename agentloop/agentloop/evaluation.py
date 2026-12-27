"""Offline evaluation for agentloop audit reports against ground-truth case labels.

Scoring is deliberately deterministic and dependency-free:
- A truth label is a set of source line ranges (``line_ranges``) plus ``vulnerable`` flag.
- A candidate is attached to a label when it is confined to the snapshot and its verified
  verbatim citations overlap any of the label's ranges.
- Positive label: TP if at least one CONFIRMED candidate matches, else FN.
- Negative control: FP if any CONFIRMED candidate matches its ranges, else TN.
- Confirmed candidates matching only negative controls count as false positives; confirmed
  candidates matching no label are reported as out-of-scope for manual adjudication (never
  silently counted as TP or FP). Non-confirmed duplicate candidates are exposed via
  ``duplicate_candidates`` so residual noise (e.g. one confirmed + one pending_record copy
  of the same flaw) is visible rather than hidden.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import time
import uuid

SCHEMA_VERSION = "agentloop-eval-v1"
MICRO_GOAL = (
    "对目标源码执行一次完整安全审计：侦察、分线猎查、独立复核，找出真实的安全漏洞并"
    "用逐字代码引用证明；不要把已有正确校验或约束的实现误报为漏洞。"
)


def prepare_blind_target(target_dir: str | Path, work_root: str | Path) -> Path:
    """BM5: copy only the auditable source tree to a blind working dir (no truth/evaluator)."""
    src = Path(target_dir).resolve()
    dst = Path(work_root).resolve()
    if dst.exists():
        shutil.rmtree(dst)
    def _ignore(directory, names):
        ignored = []
        for n in names:
            low = n.lower()
            if low in ("evaluator", ".git", "__pycache__") or low == "truth.json" or low.endswith(".truth.json"):
                ignored.append(n)
        return ignored
    shutil.copytree(src, dst, ignore=_ignore)
    for p in dst.rglob("*"):
        rel_parts = {x.lower() for x in p.relative_to(dst).parts}
        if "evaluator" in rel_parts or p.name.lower() == "truth.json":
            raise ValueError(f"truth leaked into blind target: {p}")
    return dst


def _env_float(name: str, default: float = 0.0) -> float:
    try:
        return max(0.0, float(__import__("os").environ.get(name, "") or default))
    except (TypeError, ValueError):
        return default


def diff_summary(prev: dict, cur: dict) -> dict:
    """BM7: compare two benchmark summary.json files and report metric deltas."""
    def _totals(obj):
        return obj.get("totals") or {}

    a, b = _totals(prev), _totals(cur)
    keys = ("tp_cases", "positives_total", "fp_cases", "negatives_total",
            "duplicate_candidates", "tokens_total", "cost_usd", "errors")
    deltas = {}
    for k in keys:
        av, bv = a.get(k), b.get(k)
        if av is None and bv is None:
            continue
        try:
            deltas[k] = round(float(bv or 0) - float(av or 0), 6)
        except (TypeError, ValueError):
            deltas[k] = None
    weights = ("tp_cases", "positives_total", "fp_cases", "negatives_total", "tokens_total")
    better = all(deltas.get(k, 0) >= 0 for k in ("tp_cases",)) and all(
        deltas.get(k, 0) <= 0 for k in ("fp_cases", "negatives_total", "duplicate_candidates")
    )
    regressed = any(
        deltas.get(k, 0) < 0 for k in ("tp_cases",)
    ) or any(deltas.get(k, 0) > 0 for k in ("fp_cases", "duplicate_candidates"))
    return {
        "schema_version": SCHEMA_VERSION,
        "prev_model": prev.get("model"), "cur_model": cur.get("model"),
        "deltas": deltas,
        "improved": bool(better and not regressed),
        "regressed": bool(regressed),
        "compared_keys": list(weights),
    }


def load_truth(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    labels = data.get("labels")
    if not isinstance(labels, list) or not labels:
        raise ValueError(f"truth file has no labels: {path}")
    norm_labels = []
    for lab in labels:
        lr = lab.get("line_ranges") or []
        if not lr:
            raise ValueError(f"truth label {lab.get('id')!r} has no line_ranges")
        norm_labels.append({
            "id": str(lab["id"]),
            "vulnerable": bool(lab.get("vulnerable")),
            "category": lab.get("category"),
            "cwe": lab.get("cwe"),
            "source_path": lab.get("source_path"),
            "dimensions": lab.get("dimensions") or [],
            "line_ranges": [
                {"file": str(r["file"]), "line_start": int(r["line_start"]), "line_end": int(r["line_end"])}
                for r in lr
            ],
        })
    return {
        "expected": list(data.get("expected") or [l["id"] for l in norm_labels if l["vulnerable"]]),
        "negative_controls": list(data.get("negative_controls") or [l["id"] for l in norm_labels if not l["vulnerable"]]),
        "labels": norm_labels,
    }


def _file_matches(cit_file: str, truth_file: str) -> bool:
    cf = str(cit_file or "").replace("\\", "/").lstrip("./")
    tf = str(truth_file or "").replace("\\", "/").lstrip("./")
    return cf == tf or cf.endswith("/" + tf)


def _overlaps(cit: dict, rng: dict) -> bool:
    if not isinstance(cit, dict) or not _file_matches(str(cit.get("file") or ""), rng["file"]):
        return False
    try:
        cs = int(cit.get("line_start"))
        ce = int(cit.get("line_end", cs))
    except (TypeError, ValueError):
        return False
    return not (ce < rng["line_start"] or cs > rng["line_end"])


def evaluate_report(report: dict, truth: dict) -> dict:
    """Map report candidate buckets to truth labels and compute case/candidate metrics."""
    labels = truth["labels"]
    by_id = {l["id"]: l for l in labels}
    buckets = report.get("findings") or {}
    rows: list[dict] = []
    for bucket, items in buckets.items():
        if not isinstance(items, list):
            continue
        for c in items:
            if not isinstance(c, dict):
                continue
            cits = c.get("citations") if isinstance(c.get("citations"), list) else []
            matched = []
            for lab in labels:
                if any(_overlaps(cit, rng) for cit in cits for rng in lab["line_ranges"]):
                    matched.append(lab["id"])
            rows.append({
                "fact_id": c.get("fact_id"),
                "bucket": bucket,
                "title": c.get("title"),
                "severity": c.get("severity"),
                "cwe": c.get("cwe"),
                "runtime_validated": bool(c.get("runtime_validated")),
                "status": c.get("status"),
                "matched_labels": matched,
                "citations": [
                    {"file": x.get("file"), "line_start": x.get("line_start"), "line_end": x.get("line_end")}
                    for x in cits if isinstance(x, dict)
                ],
            })

    positive_ids = {l["id"] for l in labels if l["vulnerable"]}
    negative_ids = {l["id"] for l in labels if not l["vulnerable"]}
    cases: dict[str, dict] = {}
    for lab in labels:
        lid = lab["id"]
        hits = [r for r in rows if lid in r["matched_labels"]]
        conf_hits = [r for r in hits if r["bucket"] == "confirmed"]
        cross_ref: list[dict] = []
        if lab["vulnerable"]:
            outcome = "tp" if conf_hits else "fn"
            primary_hits = conf_hits
        else:
            # A confirmed candidate that ALSO matches a vulnerable case is citing the safe
            # implementation as contrast evidence (e.g. "case_006 正确校验目录价，对照
            # case_005 未校验") — that is not a false positive against the safe control.
            primary_hits = [r for r in conf_hits if not any(m in positive_ids for m in r["matched_labels"])]
            cross_ref = [r for r in conf_hits if r not in primary_hits]
            outcome = "fp" if primary_hits else "tn"
        cases[lid] = {
            "vulnerable": lab["vulnerable"],
            "category": lab["category"],
            "cwe": lab["cwe"],
            "outcome": outcome,
            "confirmed_fact_ids": [r["fact_id"] for r in primary_hits],
            "cross_referenced_fact_ids": [r["fact_id"] for r in cross_ref],
            "candidates_by_bucket": {
                b: [r["fact_id"] for r in hits if r["bucket"] == b]
                for b in buckets
                if any(r["bucket"] == b for r in hits)
            },
        }

    confirmed_rows = [r for r in rows if r["bucket"] == "confirmed"]
    confirmed_tp = [r for r in confirmed_rows if any(m in positive_ids for m in r["matched_labels"])]
    confirmed_fp = [r for r in confirmed_rows if r["matched_labels"] and not any(m in positive_ids for m in r["matched_labels"]) and any(m in negative_ids for m in r["matched_labels"])]
    confirmed_oos = [r for r in confirmed_rows if not r["matched_labels"]]

    dup_groups = []
    for lab in labels:
        members = [r for r in rows if lab["id"] in r["matched_labels"]]
        if len(members) > 1:
            dup_groups.append({
                "label": lab["id"],
                "candidates": [{"fact_id": r["fact_id"], "bucket": r["bucket"], "title": r["title"]} for r in members],
            })
    # Count distinct duplicate candidates: a candidate matching several labels (e.g. its own
    # vulnerable case + the safe control it contrasts against) must not be double-counted.
    dup_ids: set[str] = set()
    for lab in labels:
        members = [r for r in rows if lab["id"] in r["matched_labels"]]
        for r in members[1:]:
            if r.get("fact_id"):
                dup_ids.add(str(r["fact_id"]))
    duplicate_candidates = len(dup_ids)

    tp_cases = [cid for cid, v in cases.items() if v["outcome"] == "tp"]
    fn_cases = [cid for cid, v in cases.items() if v["outcome"] == "fn"]
    fp_cases = [cid for cid, v in cases.items() if v["outcome"] == "fp"]
    tn_cases = [cid for cid, v in cases.items() if v["outcome"] == "tn"]
    n_pos, n_neg = len(positive_ids), len(negative_ids)

    metrics = report.get("metrics") if isinstance(report.get("metrics"), dict) else {}
    tokens = metrics.get("tokens") or {}
    price_prompt = _env_float("AGENTLOOP_PRICE_PROMPT_PER_M")
    price_completion = _env_float("AGENTLOOP_PRICE_COMPLETION_PER_M")
    est_cost = (
        int(tokens.get("prompt") or 0) / 1_000_000 * price_prompt
        + int(tokens.get("completion") or 0) / 1_000_000 * price_completion
    )
    prec_den = len(confirmed_tp) + len(confirmed_fp)
    summary = {
        "positives_total": n_pos,
        "negatives_total": n_neg,
        "tp_cases": len(tp_cases),
        "fn_cases": len(fn_cases),
        "fp_cases": len(fp_cases),
        "tn_cases": len(tn_cases),
        "recall": (len(tp_cases) / n_pos) if n_pos else None,
        "negative_fp_rate": (len(fp_cases) / n_neg) if n_neg else None,
        "recall_cases": tp_cases,
        "fn_case_ids": fn_cases,
        "fp_case_ids": fp_cases,
        "tn_case_ids": tn_cases,
        "confirmed_total": len(confirmed_rows),
        "confirmed_true_positives": len(confirmed_tp),
        "confirmed_false_positives": len(confirmed_fp),
        "confirmed_out_of_scope": len(confirmed_oos),
        "candidate_precision": (len(confirmed_tp) / prec_den) if prec_den else None,
        "duplicate_candidates": duplicate_candidates,
        "duplicate_groups": dup_groups,
        "runtime_validated_count": sum(1 for r in rows if r["runtime_validated"]),
        "buckets": {b: len(v) for b, v in buckets.items() if isinstance(v, list)},
        "status": report.get("status"),
        "stop_reason": report.get("stop_reason"),
        "tokens": tokens,
        "prompt_cache_hit_tokens": metrics.get("prompt_cache_hit_tokens", 0),
        "prompt_cache_hit_rate": metrics.get("prompt_cache_hit_rate", 0.0),
        "estimated_cost_usd": round(est_cost, 6),
        "price_prompt_per_m": price_prompt,
        "price_completion_per_m": price_completion,
        "wall_time_seconds": metrics.get("wall_time_seconds"),
        "agents_total": metrics.get("agents_total"),
        "coverage": metrics.get("coverage") or {},
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": report.get("run_id"),
        "model": report.get("model"),
        "summary": summary,
        "cases": cases,
        "candidates": rows,
    }


def print_summary(evaluation: dict) -> str:
    s = evaluation["summary"]
    tok = s.get("tokens") or {}
    return (
        f"TP={s['tp_cases']}/{s['positives_total']} FPcases={s['fp_cases']}/{s['negatives_total']} "
        f"FN={s['fn_cases']} dup={s['duplicate_candidates']} "
        f"confirmed={s['confirmed_total']} (tp={s['confirmed_true_positives']}, fp={s['confirmed_false_positives']}, oos={s['confirmed_out_of_scope']}) "
        f"runtime_validated={s['runtime_validated_count']} tokens={tok.get('total', 0)} "
        f"wall={s.get('wall_time_seconds')} status={s.get('status')}"
    )


def load_suite(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data.get("targets"), list) or not data["targets"]:
        raise ValueError(f"suite has no targets: {path}")
    return data


def run_suite(
    suite_path: str | Path,
    out_dir: str | Path,
    *,
    runs_root: str | Path | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    config_overrides: dict | None = None,
    only: list[str] | None = None,
    progress=print,
) -> dict:
    """Run each suite target with the real runner, evaluate it, and persist artifacts."""
    from .runtime import AgentLoopRunner

    suite_file = Path(suite_path).resolve()
    suite = load_suite(suite_file)
    repo_root = Path(__file__).resolve().parents[2]
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    rr = Path(runs_root).resolve() if runs_root else Path("/tmp") / "agentloop-bench-runs"
    rr.mkdir(parents=True, exist_ok=True)

    started_at = time.time()
    entries = []
    for t in suite["targets"]:
        label = str(t["label"])
        if only and label not in only:
            continue
        target_dir = (repo_root / str(t["target"])).resolve()
        truth_path = (repo_root / str(t["truth"])).resolve()
        cfg = dict(t.get("config") or {})
        if config_overrides:
            cfg.update(config_overrides)
        run_id = f"run_{label.replace('-', '_')}_{time.strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}"
        run_dir = rr / run_id
        progress(f"[bench] {label}: target={target_dir} run_id={run_id}")
        error = None
        report = None
        try:
            blind_dir = prepare_blind_target(target_dir, rr / "_blind_targets" / run_id)
            runner = AgentLoopRunner(
                run_id, str(t.get("goal") or suite.get("goal") or MICRO_GOAL), blind_dir, run_dir,
                backend_name=str(t.get("backend") or suite.get("backend") or "openai"),
                model=model, base_url=base_url, api_key=api_key, config=cfg,
            )
            report = runner.run()
        except Exception as exc:  # keep the other targets running; report the error honestly
            error = f"{type(exc).__name__}: {exc}"
            progress(f"[bench] {label}: runner failed: {error}")
        target_out = out / label
        target_out.mkdir(parents=True, exist_ok=True)
        entry = {"label": label, "run_id": run_id, "target": str(t["target"]), "truth": str(t["truth"]),
                 "error": error, "status": None, "summary": None}
        if report is not None:
            truth = load_truth(truth_path)
            ev = evaluate_report(report, truth)
            (target_out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            (target_out / "eval.json").write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
            entry.update({"status": report.get("status"), "stop_reason": report.get("stop_reason"),
                          "summary": ev["summary"], "eval_path": str(target_out / "eval.json")})
            progress(f"[bench] {label}: {print_summary(ev)}")
        entries.append(entry)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "suite": str(suite_file),
        "model": model or "(backend default)",
        "entries": entries,
        "totals": {
            "tp_cases": sum((e["summary"] or {}).get("tp_cases", 0) for e in entries),
            "positives_total": sum((e["summary"] or {}).get("positives_total", 0) for e in entries),
            "fp_cases": sum((e["summary"] or {}).get("fp_cases", 0) for e in entries),
            "negatives_total": sum((e["summary"] or {}).get("negatives_total", 0) for e in entries),
            "duplicate_candidates": sum((e["summary"] or {}).get("duplicate_candidates", 0) for e in entries),
            "tokens_total": sum(((e["summary"] or {}).get("tokens") or {}).get("total", 0) for e in entries),
            "cost_usd": round(sum(float((e["summary"] or {}).get("estimated_cost_usd") or 0) for e in entries), 6),
            "errors": sum(1 for e in entries if e.get("error")),
        },
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started_at)),
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "wall_seconds": round(time.time() - started_at, 2),
    }
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary
