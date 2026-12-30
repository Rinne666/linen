"""Deterministic coverage ledger for six-phase audits.

The ledger is derived from runtime evidence only:
- frozen snapshot manifest (code file list + line counts)
- actual tool access log (read_code_slice / grep_source)
- hunter ``coverage_unit`` facts (claims are checked against the tool log)
- candidate citations (checked against manifest and actual reads)

The model never authors the ledger; its claims are validated against evidence.
"""
from __future__ import annotations

from pathlib import Path
import time

SCHEMA_VERSION = "agentloop.coverage-ledger.v1"
LEDGER_FILENAME = "coverage_ledger.json"
VALID_STATUSES = ("read", "grep_only", "unread")


def _code_exts() -> set[str]:
    from .runtime import CODE_EXTS
    return CODE_EXTS


def _is_code_file(path: str, exts: set[str]) -> bool:
    try:
        return Path(str(path)).suffix.lower() in exts
    except Exception:
        return False


def _err(code: str, detail: str, **extra) -> dict:
    out = {"code": code, "detail": detail}
    for k, v in extra.items():
        if v is not None:
            out[k] = v
    return out


def _as_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _normalize_access(access) -> dict[str, dict[str, list[str]]]:
    out: dict[str, dict[str, list[str]]] = {}
    if not isinstance(access, dict):
        return out
    for path, entry in access.items():
        if not isinstance(path, str) or not path:
            continue
        if not isinstance(entry, dict):
            continue
        read_by = entry.get("read") if isinstance(entry.get("read"), list) else []
        grep_by = entry.get("grep") if isinstance(entry.get("grep"), list) else []
        out[path] = {
            "read": sorted({str(a) for a in read_by if a}),
            "grep": sorted({str(a) for a in grep_by if a}),
        }
    return out


def _unsupported_claim_paths(claim: dict, manifest, actual_access) -> list[str]:
    reviewed = claim.get("reviewed_paths") if isinstance(claim.get("reviewed_paths"), list) else []
    agent_id = str(claim.get("agent_id") or "")
    bad: list[str] = []
    for raw in reviewed:
        p = str(raw)
        if manifest is not None and p not in manifest:
            bad.append(p)
            continue
        if actual_access is not None:
            readers = (actual_access.get(p) or {}).get("read") or []
            if agent_id not in readers:
                bad.append(p)
    if actual_access is None and not bad:
        stored = claim.get("unsupported_paths")
        if isinstance(stored, list) and stored:
            bad = [str(x) for x in stored]
    return sorted(set(bad))


def _assemble(store, run_id: str):
    run = store.get_run(run_id)
    if run is None:
        raise ValueError(f"run not found: {run_id}")
    manifest = run.get("manifest") or {}
    if not isinstance(manifest, dict):
        manifest = {}
    access = _normalize_access(
        store.file_access_map(run_id) if hasattr(store, "file_access_map") else {}
    )
    facts = store.list_nodes(run_id, "fact")
    exts = _code_exts()
    code_files = sorted(rel for rel in manifest if _is_code_file(rel, exts))

    candidates = [f for f in facts if f.get("fact_type") == "candidate"]
    candidates.sort(key=lambda n: (n.get("seq") or 0, n.get("id") or ""))
    candidate_entries: list[dict] = []
    path_candidates: dict[str, list[str]] = {}
    path_citation_count: dict[str, int] = {}
    for c in candidates:
        cid = str(c.get("id") or "")
        cites = []
        for cite in (c.get("citations") or []):
            if not isinstance(cite, dict):
                cites.append({"file": None, "line_start": None, "line_end": None})
                continue
            raw_file = cite.get("file")
            file_path = str(raw_file) if raw_file is not None else ""
            cites.append({
                "file": file_path or None,
                "line_start": cite.get("line_start"),
                "line_end": cite.get("line_end"),
            })
            if file_path:
                path_citation_count[file_path] = path_citation_count.get(file_path, 0) + 1
                ids = path_candidates.setdefault(file_path, [])
                if cid and cid not in ids:
                    ids.append(cid)
        candidate_entries.append({
            "fact_id": cid,
            "title": str(c.get("title") or ""),
            "severity": (c.get("meta") or {}).get("severity"),
            "citations": cites,
        })

    claims: list[dict] = []
    cov_facts = [f for f in facts if f.get("fact_type") == "coverage_unit"]
    cov_facts.sort(key=lambda n: (n.get("seq") or 0, n.get("id") or ""))
    for f in cov_facts:
        meta = f.get("meta") or {}
        raw_paths = meta.get("reviewed_paths")
        reviewed = []
        if isinstance(raw_paths, list):
            reviewed = sorted({str(p) for p in raw_paths if isinstance(p, str) and p})
        claims.append({
            "fact_id": str(f.get("id") or ""),
            "agent_id": str(f.get("author_agent_id") or meta.get("coverage_id") or ""),
            "reviewed_paths": reviewed,
        })

    units: list[dict] = []
    for rel in code_files:
        act = access.get(rel) or {}
        read_by = sorted(act.get("read") or [])
        grep_by = sorted(act.get("grep") or [])
        status = "read" if read_by else ("grep_only" if grep_by else "unread")
        meta = manifest.get(rel) if isinstance(manifest.get(rel), dict) else {}
        lines_val = meta.get("lines")
        units.append({
            "coverage_id": rel,
            "path": rel,
            "lines": int(lines_val) if isinstance(lines_val, int) and lines_val >= 0 else 0,
            "status": status,
            "read_by": read_by,
            "grep_by": grep_by,
            "candidate_fact_ids": sorted(path_candidates.get(rel, [])),
            "citation_count": int(path_citation_count.get(rel, 0)),
        })

    gaps: list[dict] = []
    for u in units:
        if u["status"] == "unread":
            gaps.append({
                "code": "unread_file",
                "path": u["path"],
                "detail": "代码文件未被 read_code_slice 精读",
            })
        elif u["status"] == "grep_only":
            gaps.append({
                "code": "grep_only_file",
                "path": u["path"],
                "detail": "仅被 grep_source 检索，未被 read_code_slice 精读",
            })
    return manifest, access, units, claims, candidate_entries, gaps


def _summary(units: list[dict], claims: list[dict], candidates: list[dict], access: dict, manifest: dict) -> dict:
    total = len(units)
    read = sum(1 for u in units if u.get("status") == "read")
    grep_only = sum(1 for u in units if u.get("status") == "grep_only")
    unread = total - read - grep_only
    unsupported = 0
    for c in claims:
        if _unsupported_claim_paths(c, manifest, access):
            unsupported += 1
    return {
        "code_files_total": total,
        "read_files": read,
        "grep_only_files": grep_only,
        "unread_files": unread,
        "coverage_pct": round(100.0 * read / total, 2) if total else 100.0,
        "candidates_total": len(candidates),
        "candidates_with_citations": sum(1 for c in candidates if c.get("citations")),
        "hunter_claims": len(claims),
        "unsupported_claims": unsupported,
        "gap_count": unread + grep_only,
        "complete": read == total,
    }


def validate_coverage_ledger(
    ledger, *, manifest: dict | None = None, actual_access: dict | None = None,
) -> dict:
    """Validate ledger structure, internal consistency, and (when given) evidence.

    Returns ``{"valid", "errors", "warnings", "checked_units", "checked_claims",
    "checked_candidates", "summary"}``. Never raises on malformed input.
    """
    errors: list[dict] = []
    warnings: list[dict] = []

    if not isinstance(ledger, dict):
        errors.append(_err("invalid_ledger", "ledger must be a JSON object"))
        return {
            "valid": False, "errors": errors, "warnings": warnings,
            "checked_units": 0, "checked_claims": 0, "checked_candidates": 0,
            "summary": {},
        }
    if ledger.get("schema_version") != SCHEMA_VERSION:
        errors.append(_err(
            "invalid_schema",
            f"schema_version must be {SCHEMA_VERSION}, got {ledger.get('schema_version')!r}",
        ))

    access = _normalize_access(actual_access) if actual_access is not None else None
    manifest_map = manifest if isinstance(manifest, dict) else None

    # ---- units -----------------------------------------------------------
    raw_units = ledger.get("units")
    if not isinstance(raw_units, list):
        errors.append(_err("invalid_units", "units must be an array"))
        raw_units = []
    units: list[dict] = []
    seen_paths: set[str] = set()
    for i, u in enumerate(raw_units):
        if not isinstance(u, dict):
            errors.append(_err("invalid_unit", f"units[{i}] must be an object"))
            continue
        path = u.get("path")
        cid = u.get("coverage_id")
        if not isinstance(path, str) or not path:
            errors.append(_err("invalid_unit_path", f"units[{i}].path must be a non-empty string"))
            continue
        if cid != path:
            errors.append(_err(
                "unit_id_mismatch",
                f"units[{i}]: coverage_id must equal path {path!r}",
                path=path,
            ))
        if path in seen_paths:
            errors.append(_err("duplicate_unit", f"duplicate unit path: {path}", path=path))
            continue
        seen_paths.add(path)
        status = u.get("status")
        if status not in VALID_STATUSES:
            errors.append(_err(
                "invalid_status", f"{path}: invalid status {status!r}", path=path,
            ))
        read_by = u.get("read_by", [])
        grep_by = u.get("grep_by", [])
        if not isinstance(read_by, list) or not all(isinstance(x, str) for x in read_by):
            errors.append(_err("invalid_unit_read_by", f"{path}: read_by must be a string array", path=path))
            read_by = []
        if not isinstance(grep_by, list) or not all(isinstance(x, str) for x in grep_by):
            errors.append(_err("invalid_unit_grep_by", f"{path}: grep_by must be a string array", path=path))
            grep_by = []
        if status == "read" and not read_by:
            errors.append(_err("status_inconsistent", f"{path}: status=read but read_by is empty", path=path))
        elif status == "grep_only" and (read_by or not grep_by):
            errors.append(_err(
                "status_inconsistent",
                f"{path}: status=grep_only requires grep_by and no read_by", path=path,
            ))
        elif status == "unread" and (read_by or grep_by):
            errors.append(_err("status_inconsistent", f"{path}: status=unread but access lists are non-empty", path=path))
        lines_val = u.get("lines")
        if lines_val is not None and (_as_int(lines_val) is None or _as_int(lines_val) < 0):
            errors.append(_err("invalid_unit_lines", f"{path}: lines must be a non-negative integer", path=path))
        units.append({
            "path": path,
            "status": status,
            "read_by": sorted(set(read_by)),
            "grep_by": sorted(set(grep_by)),
            "lines": _as_int(lines_val),
        })

    if manifest_map is not None:
        exts = _code_exts()
        code_files = sorted(rel for rel in manifest_map if _is_code_file(rel, exts))
        expected = set(code_files)
        unit_paths = {u["path"] for u in units}
        for p in sorted(expected - unit_paths):
            errors.append(_err("manifest_file_missing", f"manifest code file missing from ledger: {p}", path=p))
        for p in sorted(unit_paths - expected):
            errors.append(_err("manifest_file_unknown", f"ledger unit is not a manifest code file: {p}", path=p))
        for u in units:
            meta = manifest_map.get(u["path"])
            if isinstance(meta, dict):
                m_lines = _as_int(meta.get("lines"))
                if u.get("lines") is not None and m_lines is not None and u["lines"] != m_lines:
                    errors.append(_err(
                        "unit_line_mismatch",
                        f"{u['path']}: ledger lines {u['lines']} != manifest lines {m_lines}",
                        path=u["path"],
                    ))

    if access is not None:
        for u in units:
            path = u["path"]
            act = access.get(path) or {}
            exp_read = sorted(act.get("read") or [])
            exp_grep = sorted(act.get("grep") or [])
            exp_status = "read" if exp_read else ("grep_only" if exp_grep else "unread")
            if u["status"] != exp_status:
                errors.append(_err(
                    "status_mismatch",
                    f"{path}: ledger status {u['status']} != actual tool log {exp_status}",
                    path=path,
                ))
            if u["read_by"] != exp_read:
                errors.append(_err(
                    "access_attribution_mismatch",
                    f"{path}: read_by does not match actual read_code_slice log",
                    path=path,
                ))
            if u["grep_by"] != exp_grep:
                errors.append(_err(
                    "access_attribution_mismatch",
                    f"{path}: grep_by does not match actual grep_source log",
                    path=path,
                ))

    # ---- hunter claims ---------------------------------------------------
    raw_claims = ledger.get("hunter_claims")
    if not isinstance(raw_claims, list):
        errors.append(_err("invalid_hunter_claims", "hunter_claims must be an array"))
        raw_claims = []
    claims: list[dict] = []
    for i, c in enumerate(raw_claims):
        if not isinstance(c, dict):
            errors.append(_err("invalid_hunter_claim", f"hunter_claims[{i}] must be an object"))
            continue
        fid = c.get("fact_id")
        agent_id = c.get("agent_id")
        reviewed = c.get("reviewed_paths")
        if not isinstance(fid, str) or not fid:
            errors.append(_err("invalid_hunter_claim", f"hunter_claims[{i}].fact_id must be a non-empty string"))
        if not isinstance(agent_id, str) or not agent_id:
            errors.append(_err("invalid_hunter_claim", f"hunter_claims[{i}].agent_id must be a non-empty string"))
            agent_id = ""
        if not isinstance(reviewed, list) or not all(isinstance(p, str) for p in reviewed):
            errors.append(_err("invalid_hunter_claim", f"hunter_claims[{i}].reviewed_paths must be a string array"))
            reviewed = []
        claim = {
            "fact_id": str(fid or ""),
            "agent_id": str(agent_id or ""),
            "reviewed_paths": sorted(set(reviewed)),
            "unsupported_paths": [],
        }
        bad = _unsupported_claim_paths(claim, manifest_map, access)
        claim["unsupported_paths"] = bad
        if bad:
            errors.append(_err(
                "claim_unsupported",
                f"claim {claim['fact_id'] or '?'} by {claim['agent_id'] or '?'} lists paths not read by that agent: {', '.join(bad)}",
                fact_id=claim["fact_id"] or None,
            ))
        claims.append(claim)

    # ---- candidates / citations -----------------------------------------
    raw_cands = ledger.get("candidate_checks")
    if not isinstance(raw_cands, list):
        errors.append(_err("invalid_candidate_checks", "candidate_checks must be an array"))
        raw_cands = []
    candidates: list[dict] = []
    read_paths = {
        p for p, act in (access or {}).items() if (act.get("read") or [])
    }
    for i, c in enumerate(raw_cands):
        if not isinstance(c, dict):
            errors.append(_err("invalid_candidate_check", f"candidate_checks[{i}] must be an object"))
            continue
        fid = c.get("fact_id")
        if not isinstance(fid, str) or not fid:
            errors.append(_err("invalid_candidate_check", f"candidate_checks[{i}].fact_id must be a non-empty string"))
            fid = ""
        raw_cites = c.get("citations")
        if not isinstance(raw_cites, list):
            errors.append(_err("invalid_candidate_check", f"candidate_checks[{i}].citations must be an array", fact_id=fid or None))
            raw_cites = []
        if not raw_cites:
            errors.append(_err("candidate_missing_citations", f"candidate {fid or '?'} has no citations", fact_id=fid or None))
        citations = []
        for j, cite in enumerate(raw_cites):
            if not isinstance(cite, dict):
                errors.append(_err("citation_invalid", f"candidate {fid or '?'} citation[{j}] must be an object", fact_id=fid or None))
                continue
            file_path = cite.get("file")
            if not isinstance(file_path, str) or not file_path:
                errors.append(_err("citation_invalid", f"candidate {fid or '?'} citation[{j}] has no file", fact_id=fid or None))
                continue
            citations.append({
                "file": file_path,
                "line_start": _as_int(cite.get("line_start")),
                "line_end": _as_int(cite.get("line_end")),
            })
            ls = _as_int(cite.get("line_start"))
            le = _as_int(cite.get("line_end"))
            if ls is None or le is None or ls < 1 or le < ls:
                errors.append(_err(
                    "citation_range_invalid",
                    f"candidate {fid or '?'} citation {file_path}:{cite.get('line_start')}-{cite.get('line_end')} is invalid",
                    fact_id=fid or None, path=file_path,
                ))
            if manifest_map is not None and file_path not in manifest_map:
                errors.append(_err(
                    "citation_file_missing",
                    f"candidate {fid or '?'} cites file not in frozen manifest: {file_path}",
                    fact_id=fid or None, path=file_path,
                ))
            elif manifest_map is not None:
                meta = manifest_map.get(file_path)
                max_lines = _as_int(meta.get("lines")) if isinstance(meta, dict) else None
                if ls is not None and le is not None and ls >= 1 and le >= ls and max_lines and le > max_lines:
                    errors.append(_err(
                        "citation_range_invalid",
                        f"candidate {fid or '?'} citation {file_path}:{ls}-{le} exceeds file line count {max_lines}",
                        fact_id=fid or None, path=file_path,
                    ))
            if access is not None and file_path not in read_paths:
                warnings.append(_err(
                    "citation_file_unread",
                    f"candidate {fid or '?'} cites {file_path} which no agent read with read_code_slice",
                    fact_id=fid or None, path=file_path,
                ))
        candidates.append({"fact_id": fid, "citations": citations})

    # ---- summary consistency --------------------------------------------
    summary = ledger.get("summary")
    if not isinstance(summary, dict):
        errors.append(_err("invalid_summary", "summary must be an object"))
        summary = {}
    total = len(units)
    read = sum(1 for u in units if u.get("status") == "read")
    grep_only = sum(1 for u in units if u.get("status") == "grep_only")
    unread = total - read - grep_only
    unsupported = sum(1 for c in claims if c.get("unsupported_paths"))
    recomputed = {
        "code_files_total": total,
        "read_files": read,
        "grep_only_files": grep_only,
        "unread_files": unread,
        "coverage_pct": round(100.0 * read / total, 2) if total else 100.0,
        "candidates_total": len(candidates),
        "candidates_with_citations": sum(1 for c in candidates if c.get("citations")),
        "hunter_claims": len(claims),
        "unsupported_claims": unsupported,
        "gap_count": unread + grep_only,
        "complete": read == total,
    }
    for key, expected in recomputed.items():
        actual = summary.get(key)
        if key == "coverage_pct":
            ok = isinstance(actual, (int, float)) and not isinstance(actual, bool) and abs(float(actual) - float(expected)) <= 0.05
        elif key == "complete":
            ok = isinstance(actual, bool) and actual == expected
        else:
            ok = isinstance(actual, int) and not isinstance(actual, bool) and actual == expected
        if not ok:
            errors.append(_err(
                "summary_mismatch",
                f"summary.{key} is {actual!r}, expected {expected!r}",
                field=key,
            ))

    if manifest_map is not None and not any(_is_code_file(p, _code_exts()) for p in manifest_map):
        warnings.append(_err("no_code_files", "manifest contains no code files; coverage is trivially complete"))

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "checked_units": len(units),
        "checked_claims": len(claims),
        "checked_candidates": len(candidates),
        "summary": recomputed,
    }


def build_coverage_ledger(store, run_id: str, *, generated_at: float | None = None) -> dict:
    """Build and validate the deterministic coverage ledger for one run."""
    run = store.get_run(run_id)
    if run is None:
        raise ValueError(f"run not found: {run_id}")
    manifest, access, units, claims, candidates, gaps = _assemble(store, run_id)
    ledger = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "generated_at": round(float(generated_at if generated_at is not None else time.time()), 3),
        "source_digest": run.get("source_digest") or "",
        "manifest_files": len(manifest),
        "manifest_code_files": len(units),
        "summary": _summary(units, claims, candidates, access, manifest),
        "units": units,
        "hunter_claims": claims,
        "candidate_checks": candidates,
        "gaps": gaps,
        "validation": {},
    }
    val = validate_coverage_ledger(ledger, manifest=manifest, actual_access=access)
    ledger["validation"] = val
    ledger["summary"]["valid"] = bool(val["valid"])
    ledger["summary"]["error_count"] = len(val["errors"])
    return ledger


def ledger_brief(ledger: dict, *, max_errors: int = 10, max_gaps: int = 20) -> dict:
    """Compact summary safe for prompts, API details and finish responses."""
    if not isinstance(ledger, dict):
        return {"valid": False, "complete": False, "error_count": 0, "gap_count": 0, "errors": [], "gaps": []}
    val = ledger.get("validation") if isinstance(ledger.get("validation"), dict) else {}
    summary = ledger.get("summary") if isinstance(ledger.get("summary"), dict) else {}
    errors = val.get("errors") if isinstance(val.get("errors"), list) else []
    warnings = val.get("warnings") if isinstance(val.get("warnings"), list) else []
    gaps = ledger.get("gaps") if isinstance(ledger.get("gaps"), list) else []
    return {
        "schema_version": ledger.get("schema_version"),
        "valid": bool(val.get("valid")),
        "complete": bool(summary.get("complete")),
        "code_files_total": int(summary.get("code_files_total") or 0),
        "read_files": int(summary.get("read_files") or 0),
        "grep_only_files": int(summary.get("grep_only_files") or 0),
        "unread_files": int(summary.get("unread_files") or 0),
        "coverage_pct": float(summary.get("coverage_pct") or 0.0),
        "candidates_with_citations": int(summary.get("candidates_with_citations") or 0),
        "hunter_claims": int(summary.get("hunter_claims") or 0),
        "unsupported_claims": int(summary.get("unsupported_claims") or 0),
        "gap_count": len(gaps),
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors[:max_errors],
        "warnings": warnings[:max_errors],
        "gaps": gaps[:max_gaps],
    }


def validate_ledger_against_run(
    ledger, store, run_id: str, *, fresh: dict | None = None,
) -> dict:
    """Validate a stored/tampered ledger against live run evidence.

    Runs the structural/evidence validation first, then compares claims,
    candidate citations and unit accounting with a freshly built ledger.
    """
    run = store.get_run(run_id)
    if run is None:
        raise ValueError(f"run not found: {run_id}")
    manifest = run.get("manifest") or {}
    access = _normalize_access(
        store.file_access_map(run_id) if hasattr(store, "file_access_map") else {}
    )
    base = validate_coverage_ledger(ledger, manifest=manifest if isinstance(manifest, dict) else {}, actual_access=access)
    errors = list(base.get("errors") or [])
    if fresh is None:
        fresh = build_coverage_ledger(store, run_id)

    def add(code: str, detail: str, **extra) -> None:
        item = _err(code, detail, **extra)
        if not any(e.get("code") == item["code"] and e.get("detail") == item["detail"] for e in errors):
            errors.append(item)

    if not isinstance(ledger, dict):
        return {"valid": False, "errors": errors, "warnings": base.get("warnings") or []}

    l_claims = {
        c.get("fact_id"): c for c in (ledger.get("hunter_claims") or []) if isinstance(c, dict) and c.get("fact_id")
    }
    f_claims = {c["fact_id"]: c for c in fresh.get("hunter_claims") or []}
    if set(l_claims) != set(f_claims):
        add(
            "ledger_claims_mismatch",
            f"hunter claims differ from run facts: ledger={sorted(set(l_claims) - set(f_claims))}, missing={sorted(set(f_claims) - set(l_claims))}",
        )
    for fid in sorted(set(l_claims) & set(f_claims)):
        l_rev = sorted({str(p) for p in (l_claims[fid].get("reviewed_paths") or [])})
        f_rev = sorted({str(p) for p in (f_claims[fid].get("reviewed_paths") or [])})
        if l_rev != f_rev:
            add("ledger_claims_mismatch", f"claim {fid} reviewed_paths differ from evidence", fact_id=fid)

    l_cands = {
        c.get("fact_id"): c for c in (ledger.get("candidate_checks") or []) if isinstance(c, dict) and c.get("fact_id")
    }
    f_cands = {c["fact_id"]: c for c in fresh.get("candidate_checks") or []}
    if set(l_cands) != set(f_cands):
        add(
            "ledger_candidates_mismatch",
            f"candidate checks differ from run facts: extra={sorted(set(l_cands) - set(f_cands))}, missing={sorted(set(f_cands) - set(l_cands))}",
        )
    for fid in sorted(set(l_cands) & set(f_cands)):
        def _norm(cites):
            out = []
            for cite in cites or []:
                if not isinstance(cite, dict):
                    continue
                out.append((str(cite.get("file") or ""), _as_int(cite.get("line_start")), _as_int(cite.get("line_end"))))
            return sorted(out)
        if _norm(l_cands[fid].get("citations")) != _norm(f_cands[fid].get("citations")):
            add("ledger_citations_mismatch", f"candidate {fid} citations differ from run facts", fact_id=fid)

    l_units = {
        u.get("path"): u for u in (ledger.get("units") or [])
        if isinstance(u, dict) and isinstance(u.get("path"), str)
    }
    f_units = {u["path"]: u for u in fresh.get("units") or []}
    if set(l_units) != set(f_units):
        add(
            "ledger_units_mismatch",
            f"unit paths differ from manifest/evidence: extra={sorted(set(l_units) - set(f_units))}, missing={sorted(set(f_units) - set(l_units))}",
        )
    for path in sorted(set(l_units) & set(f_units)):
        lu, fu = l_units[path], f_units[path]
        for key in ("status", "read_by", "grep_by", "candidate_fact_ids", "citation_count", "lines"):
            if key in ("read_by", "grep_by", "candidate_fact_ids"):
                lv = sorted(lu.get(key) or []) if isinstance(lu.get(key), list) else lu.get(key)
                fv = sorted(fu.get(key) or []) if isinstance(fu.get(key), list) else fu.get(key)
            else:
                lv, fv = lu.get(key), fu.get(key)
            if lv != fv:
                add(
                    "ledger_units_mismatch",
                    f"{path}: ledger {key} differs from evidence (ledger={lv!r}, evidence={fv!r})",
                    path=path,
                )

    for key in (
        "code_files_total", "read_files", "grep_only_files", "unread_files", "coverage_pct",
        "candidates_total", "candidates_with_citations", "hunter_claims", "unsupported_claims",
        "gap_count", "complete",
    ):
        ls = (ledger.get("summary") or {}).get(key) if isinstance(ledger.get("summary"), dict) else None
        fs = (fresh.get("summary") or {}).get(key)
        if key == "coverage_pct":
            same = isinstance(ls, (int, float)) and not isinstance(ls, bool) and abs(float(ls) - float(fs or 0.0)) <= 0.05
        else:
            same = ls == fs
        if not same:
            add("ledger_summary_mismatch", f"summary.{key} differs from evidence (ledger={ls!r}, evidence={fs!r})", field=key)

    l_gaps = ledger.get("gaps") if isinstance(ledger.get("gaps"), list) else []
    f_gaps = fresh.get("gaps") or []
    l_gap_keys = sorted((str(g.get("code")), str(g.get("path"))) for g in l_gaps if isinstance(g, dict))
    f_gap_keys = sorted((str(g.get("code")), str(g.get("path"))) for g in f_gaps if isinstance(g, dict))
    if l_gap_keys != f_gap_keys:
        add("ledger_gaps_mismatch", "gap list differs from evidence")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": base.get("warnings") or [],
        "checked_units": len(l_units),
        "checked_claims": len(l_claims),
        "checked_candidates": len(l_cands),
        "summary": fresh.get("summary") or {},
    }
