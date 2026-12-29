"""Heuristic cross-run finding alignment (same issue across two runs).

Normalizes candidates from report.findings across buckets and pairs them by
CWE, cited file/line overlap/nearness, and normalized title similarity. Results
are advisory: callers get the matched evidence, never a mutated report.
"""
from __future__ import annotations

import difflib
import re
from typing import Any

BUCKET_ORDER = ("confirmed", "needs_validation", "unverified_candidates", "rejected", "needs_tiebreak")
BUCKET_LABELS = {
    "confirmed": "Agent 已确认",
    "needs_validation": "待运行时验证",
    "unverified_candidates": "未核验",
    "rejected": "已驳回",
    "needs_tiebreak": "待仲裁",
}


def _norm_cwe(v: Any) -> str:
    return str(v or "").strip().upper()


def _norm_title(v: Any) -> str:
    s = str(v or "").lower()
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", s)


def _title_sim(a: Any, b: Any) -> float:
    sa, sb = _norm_title(a), _norm_title(b)
    if not sa or not sb:
        return 0.0
    return difflib.SequenceMatcher(None, sa, sb).ratio()


def _citations(item: dict) -> list[dict]:
    out = []
    for c in (item.get("citations") or []):
        if not isinstance(c, dict):
            continue
        f = str(c.get("file") or c.get("path") or "")
        ls = c.get("line_start", c.get("line"))
        le = c.get("line_end", ls)
        try:
            ls = int(ls) if ls is not None else None
        except (TypeError, ValueError):
            ls = None
        try:
            le = int(le) if le is not None else ls
        except (TypeError, ValueError):
            le = ls
        if f and ls is not None:
            out.append({"file": f, "line_start": ls, "line_end": le if le is not None else ls})
    return out


def _overlap(ci: list[dict], cj: list[dict], tolerance: int = 2) -> tuple[bool, float]:
    for a in ci:
        for b in cj:
            if a["file"] != b["file"]:
                continue
            overlap = min(a["line_end"] or a["line_start"], b["line_end"] or b["line_start"]) - max(a["line_start"], b["line_start"])
            if overlap >= 0:
                return True, 0.0
            gap = min(abs(a["line_start"] - b["line_end"]), abs(b["line_start"] - a["line_end"]))
            if gap <= tolerance:
                return True, float(gap)
    return False, 9999.0


def _file_distance(ci: list[dict], cj: list[dict]) -> tuple[str | None, int]:
    best = (None, 999999)
    for a in ci:
        for b in cj:
            if a["file"] != b["file"]:
                continue
            gap = min(abs(a["line_start"] - b["line_end"]), abs(b["line_start"] - a["line_end"]), abs(a["line_start"] - b["line_start"]))
            if gap < best[1]:
                best = (a["file"], gap)
    return best


def _score(a: dict, b: dict) -> tuple[float, str] | None:
    cwe_a, cwe_b = _norm_cwe(a.get("cwe")), _norm_cwe(b.get("cwe"))
    same_cwe = bool(cwe_a and cwe_a == cwe_b)
    overlap, _gap = _overlap(_citations(a), _citations(b))
    file_same, line_gap = _file_distance(_citations(a), _citations(b))
    sim = _title_sim(a.get("title"), b.get("title"))
    if same_cwe and overlap:
        return 100.0 + 10.0 * sim, "CWE + 引用行重叠"
    if same_cwe and file_same:
        if line_gap <= 60:
            return 88.0 - min(line_gap, 60) * 0.2 + 6.0 * sim, f"CWE + 同文件近邻（行距 {line_gap}）"
    if overlap and sim >= 0.45:
        return 80.0 + 10.0 * sim, "引用行重叠 + 标题相似"
    if same_cwe and sim >= 0.35:
        return 70.0 + 20.0 * sim, f"CWE + 标题相似 {sim:.2f}"
    if sim >= 0.62:
        return 65.0 + 15.0 * sim, f"标题相似 {sim:.2f}"
    if same_cwe and file_same and line_gap <= 200:
        return 55.0 - line_gap * 0.05 + 5.0 * sim, f"CWE + 同文件（行距 {line_gap}）"
    return None


def flatten_findings(report: dict, run_id: str = "") -> list[dict]:
    out = []
    findings = (report or {}).get("findings") or {}
    for bucket in list(BUCKET_ORDER) + [k for k in findings if k not in BUCKET_ORDER]:
        arr = findings.get(bucket) or []
        if not isinstance(arr, list):
            continue
        for idx, it in enumerate(arr):
            if not isinstance(it, dict):
                continue
            row = dict(it)
            row["_run"] = run_id or (report or {}).get("run_id") or ""
            row["_bucket"] = bucket
            row["_bucket_label"] = BUCKET_LABELS.get(bucket, bucket)
            row["_idx"] = idx
            out.append(row)
    return out


def compare_reports(report_a: dict, report_b: dict, run_id_a: str, run_id_b: str, threshold: float = 40.0) -> dict:
    a_items = flatten_findings(report_a, run_id_a)
    b_items = flatten_findings(report_b, run_id_b)
    pairs = []
    for i, a in enumerate(a_items):
        for j, b in enumerate(b_items):
            sc = _score(a, b)
            if sc and sc[0] >= threshold:
                pairs.append((sc[0], sc[1], i, j))
    pairs.sort(key=lambda x: (-x[0], x[2], x[3]))
    used_a, used_b = set(), set()
    groups = []
    for score, reason, i, j in pairs:
        if i in used_a or j in used_b:
            continue
        used_a.add(i); used_b.add(j)
        a, b = a_items[i], b_items[j]
        gid = "grp_%02d" % (len(groups) + 1)
        a = {**a, "_group": gid}; b = {**b, "_group": gid}
        bucket_change = None
        if a["_bucket"] != b["_bucket"]:
            bucket_change = f"{a['_bucket_label']} → {b['_bucket_label']}"
        sev_a = str(a.get("severity") or "").strip().lower()
        sev_b = str(b.get("severity") or "").strip().lower()
        severity_change = f"{sev_a or '—'} → {sev_b or '—'}" if sev_a != sev_b else None
        groups.append({
            "id": gid, "status": "both", "match_score": round(score, 1), "match_reason": reason,
            "bucket_change": bucket_change, "severity_change": severity_change,
            "a": [a], "b": [b],
            "cwe": _norm_cwe(a.get("cwe")) or _norm_cwe(b.get("cwe")),
            "location": _location(a) or _location(b),
            "title": a.get("title") or b.get("title") or "",
        })
    for i, a in enumerate(a_items):
        if i not in used_a:
            groups.append({"id": "only_a_%02d" % (i + 1), "status": "only_a", "a": [a], "b": [],
                           "cwe": _norm_cwe(a.get("cwe")), "location": _location(a), "title": a.get("title") or ""})
    for j, b in enumerate(b_items):
        if j not in used_b:
            groups.append({"id": "only_b_%02d" % (j + 1), "status": "only_b", "a": [], "b": [b],
                           "cwe": _norm_cwe(b.get("cwe")), "location": _location(b), "title": b.get("title") or ""})
    status_order = {"both": 0, "only_a": 1, "only_b": 2}
    groups.sort(key=lambda g: (status_order[g["status"]], -g.get("match_score", 0), g["id"]))
    both = sum(1 for g in groups if g["status"] == "both")
    only_a = sum(1 for g in groups if g["status"] == "only_a")
    only_b = sum(1 for g in groups if g["status"] == "only_b")
    changes = [g for g in groups if g.get("bucket_change")]
    sev_changes = [g for g in groups if g.get("severity_change")]
    identical = (only_a == 0 and only_b == 0 and len(changes) == 0 and len(sev_changes) == 0)
    return {
        "run_a": run_id_a, "run_b": run_id_b,
        "summary": {"a_total": len(a_items), "b_total": len(b_items), "both": both,
                    "only_a": only_a, "only_b": only_b, "groups": len(groups),
                    "bucket_changes": len(changes), "severity_changes": len(sev_changes),
                    "added": only_b, "removed": only_a, "persisting": both,
                    "identical": identical},
        "counts": {"a": _bucket_counts(a_items), "b": _bucket_counts(b_items)},
        "groups": groups,
        "note": "启发式对齐（CWE + 引用文件/行区间重叠或近邻 + 标题相似度），仅作人工对照参考，不改写任何运行报告。",
    }


def _bucket_counts(items: list[dict]) -> dict:
    out = {}
    for it in items:
        b = it.get("_bucket") or "unknown"
        out[b] = out.get(b, 0) + 1
    return out


def _location(item: dict) -> str:
    cs = _citations(item)
    if not cs:
        return ""
    c = cs[0]
    return f"{c['file']}:{c['line_start']}" + (f"-{c['line_end']}" if c["line_end"] != c["line_start"] else "")
