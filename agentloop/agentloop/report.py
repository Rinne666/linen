"""Deterministic report projection from the event-sourced graph (never Lead prose)."""

from __future__ import annotations

from pathlib import Path
import time

from .gates import (
    candidate_review_pair, convergence_assessment, evaluate_candidate, latest_questions, latest_plan_items,
    open_plan_items, open_questions, verdict_conflicts, phase_obligations, phase_obligations_brief,
    normalize_gate,
)
from .redact import redact_text
from .telemetry import aggregate_agent_telemetry
from .runtime import CODE_EXTS
from .coverage_ledger import build_coverage_ledger, ledger_brief


def _latest_runtime_by_candidate(facts: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for f in sorted(facts, key=lambda n: (n.get("seq") or 0, n.get("id") or "")):
        if f.get("fact_type") == "runtime_verification":
            tid = (f.get("meta") or {}).get("target_fact_id")
            if tid:
                out[str(tid)] = f  # later seq overwrites: latest verification attempt wins
    return out


def build_report(
    store, run_id: str, status: str, stop_reason: str | None, lead_summary: str,
    coverage_ledger: dict | None = None,
) -> dict:
    lead_summary = redact_text(lead_summary or "")
    run = store.get_run(run_id) or {}
    if coverage_ledger is None:
        try:
            coverage_ledger = build_coverage_ledger(store, run_id)
        except Exception:
            coverage_ledger = None
    ledger_info = ledger_brief(coverage_ledger) if isinstance(coverage_ledger, dict) else None
    cfg = run.get("config") or {}
    require_record_review = bool(cfg.get("require_record_review", True))
    agents = store.list_nodes(run_id, "agent")
    facts = store.list_nodes(run_id, "fact")
    manifest = run.get("manifest") or {}

    candidates = [f for f in facts if f.get("fact_type") == "candidate"]
    po_full = phase_obligations(facts, require_record_review)
    po_brief = phase_obligations_brief(facts, require_record_review)
    facts_by_id = {f["id"]: f for f in facts}
    final_by_cand = {}
    for ev in (po_full.get("final_verify") or {}).get("evidence") or []:
        fv_node = facts_by_id.get(ev["fact_id"]) or {}
        final_by_cand[ev["candidate_fact_id"]] = {
            "fact_id": ev["fact_id"], "decision": ev["decision"],
            "title": fv_node.get("title"), "detail": fv_node.get("detail"),
            "author_agent_id": fv_node.get("author_agent_id"), "seq": fv_node.get("seq"),
        }
    rt_by_cand = _latest_runtime_by_candidate(facts)
    rt_counts: dict[str, int] = {}
    for f in facts:
        if f.get("fact_type") == "runtime_verification":
            v = str((f.get("meta") or {}).get("verdict") or "unknown")
            rt_counts[v] = rt_counts.get(v, 0) + 1
    buckets = {"confirmed": [], "needs_validation": [], "unverified": [], "rejected": [], "needs_tiebreak": []}
    for c in candidates:
        st = evaluate_candidate(c, facts, require_record_review)
        t1, t2 = candidate_review_pair(c["id"], facts)
        v = t2 or t1
        verdict_history = [
            {
                "fact_id": vf["id"], "gate": normalize_gate((vf.get("meta") or {}).get("gate"), vf.get("author_role") or ""),
                "decision": (vf.get("meta") or {}).get("decision"),
                "author_agent_id": vf.get("author_agent_id"),
                "arbitrates_fact_id": (vf.get("meta") or {}).get("arbitrates_fact_id"),
                "seq": vf.get("seq"),
            }
            for vf in sorted(
                (f for f in facts if f.get("fact_type") == "verdict" and (f.get("meta") or {}).get("target_fact_id") == c["id"]),
                key=lambda n: (n.get("seq") or 0, n.get("id") or ""),
            )
        ]
        conflicts = verdict_conflicts(c["id"], facts)
        if not require_record_review:
            conflicts = [cf for cf in conflicts if cf["gate"] == "candidate_review"]
        rt = rt_by_cand.get(c["id"])
        rt_meta = (rt or {}).get("meta") or {}
        # Only a code-written runtime_verification fact from an independent reproducer
        # whose latest verdict is validated counts; model prose/meta never sets this flag.
        rt_ok = bool(
            rt is not None
            and rt.get("author_role") == "reproducer"
            and rt.get("author_agent_id") != c.get("author_agent_id")
            and rt_meta.get("runtime_validated") is True
            and rt_meta.get("verdict") == "validated"
            and rt_meta.get("target_fact_id") == c["id"]
        )
        rt_info = None
        if rt is not None:
            rt_info = {
                "fact_id": rt["id"], "verdict": rt_meta.get("verdict"), "validated": rt_ok,
                "execution_id": rt_meta.get("execution_id"), "result_artifact": rt_meta.get("result_artifact"),
                "job_artifact": rt_meta.get("job_artifact"),
                "test_bundle_sha256": rt_meta.get("test_bundle_sha256"),
                "fixed_files_sha256": rt_meta.get("fixed_files_sha256"),
                "policy_digest": rt_meta.get("policy_digest"), "isolation_class": rt_meta.get("isolation_class"),
                "trace_ranges_hit_vulnerable": rt_meta.get("trace_ranges_hit_vulnerable"),
                "trace_ranges_hit_fixed": rt_meta.get("trace_ranges_hit_fixed"),
                "detail": rt.get("detail"), "author_agent_id": rt.get("author_agent_id"),
            }
        entry = {
            "fact_id": c["id"],
            "title": c["title"],
            "detail": c["detail"],
            "status": "unverified" if st == "pending_record" else st,
            "raw_status": st,
            "verdict_history": verdict_history,
            "conflicts": conflicts,
            "needs_tiebreak": st == "needs_tiebreak",
            "citations": c["citations"],
            "author_agent_id": c.get("author_agent_id"),
            "severity": (c.get("meta") or {}).get("severity"),
            "cwe": (c.get("meta") or {}).get("cwe"),
            "confirmation_basis": "dual_gate_independent_static_review" if st == "confirmed" and require_record_review else ("independent_static_verdict" if st == "confirmed" else None),
            "runtime_validated": rt_ok,
            "runtime_verification": rt_info,
            "candidate_gate": (
                {"fact_id": t1["id"], "decision": t1["meta"]["decision"], "detail": t1["detail"]} if t1 else None
            ),
            "record_gate": (
                {"fact_id": t2["id"], "decision": t2["meta"]["decision"], "detail": t2["detail"]} if t2 else None
            ),
            "final_verification": final_by_cand.get(c["id"]),
            "verdict": (
                {"fact_id": v["id"], "decision": v["meta"]["decision"], "title": v["title"], "detail": v["detail"], "author_agent_id": v.get("author_agent_id")}
                if v else None
            ),
        }
        key = "unverified" if st == "pending_record" else st
        if key not in buckets:
            key = "unverified"
        buckets[key].append(entry)

    read_files, touched_files = store.coverage_files(run_id)
    code_files = sorted(rel for rel in manifest if Path(rel).suffix.lower() in CODE_EXTS)
    read_code = sorted(set(code_files) & read_files)
    unread_code = sorted(set(code_files) - read_files)
    coverage_pct = round(100.0 * len(read_code) / len(code_files), 2) if code_files else 100.0

    tokens = {"prompt": 0, "completion": 0, "total": 0, "cached": 0}
    by_role: dict[str, int] = {}
    by_state: dict[str, int] = {}
    max_depth = 0
    for a in agents:
        t = a.get("tokens") or {}
        for k in tokens:
            tokens[k] += int(t.get(k) or 0)
        role = a.get("role", "unknown")
        by_role[role] = by_role.get(role, 0) + 1
        st = a.get("state", "unknown")
        by_state[st] = by_state.get(st, 0) + 1
        max_depth = max(max_depth, int(a.get("depth") or 0))
    context_metrics = aggregate_agent_telemetry(agents)
    prompt_total = int(tokens.get("prompt") or 0)
    cached_total = int(tokens.get("cached") or 0)

    now = time.time()
    created_at = float(run.get("created_at") or now)
    finished_at = run.get("finished_at") or now
    rejections = store.rejection_count(run_id)

    metrics = {
        "agents_total": len(agents), "agents_by_role": by_role, "agents_by_state": by_state,
        "facts_total": len(facts), "max_depth": max_depth,
        "tokens": tokens,
        "prompt_cache_hit_tokens": cached_total,
        "prompt_cache_hit_rate": round(cached_total / prompt_total, 4) if prompt_total else 0.0,
        "context": context_metrics,
        "citation_rejections": rejections,
        "wall_time_seconds": round(max(0.0, finished_at - created_at), 2),
        "candidate_counts": {k: len(v) for k, v in buckets.items()},
        "runtime_verifications": {
            "attempts_by_verdict": rt_counts,
            "runtime_validated_candidates": sum(1 for items in buckets.values() for it in items if it["runtime_validated"]),
        },
        "coverage": {
            "code_files_total": len(code_files), "code_files_read": len(read_code),
            "read_code_files": read_code,
            "unread_code_files": unread_code, "coverage_pct": coverage_pct,
        },
        "assumption_space_exhaustiveness": "not_proven",
        "phase_obligations": po_brief,
    }

    all_q = latest_questions(facts)
    plan_items = latest_plan_items(facts)
    open_q = [q for q in all_q if q.get("status") == "open"]
    plan_open = open_plan_items(facts)
    metrics["open_questions_count"] = len(open_q)
    metrics["plan_items_count"] = len(plan_items)
    metrics["plan_open_items_count"] = len(plan_open)
    metrics["conflicts_arbitrated"] = sum(
        1 for items in buckets.values() for it in items
        for cf in it.get("conflicts", []) if cf.get("resolved")
    )
    metrics["conflicts_unresolved"] = sum(
        1 for items in buckets.values() for it in items
        for cf in it.get("conflicts", []) if not cf.get("resolved")
    )
    if ledger_info is not None:
        metrics["coverage_ledger"] = {
            "schema_version": ledger_info.get("schema_version"),
            "valid": bool(ledger_info.get("valid")),
            "complete": bool(ledger_info.get("complete")),
            "error_count": int(ledger_info.get("error_count") or 0),
            "warning_count": int(ledger_info.get("warning_count") or 0),
            "gap_count": int(ledger_info.get("gap_count") or 0),
            "unsupported_claims": int(ledger_info.get("unsupported_claims") or 0),
            "errors": ledger_info.get("errors") or [],
            "warnings": ledger_info.get("warnings") or [],
            "ledger_file": "coverage_ledger.json",
        }
        metrics["coverage"]["ledger_valid"] = bool(ledger_info.get("valid"))
        metrics["coverage"]["ledger_complete"] = bool(ledger_info.get("complete"))
        metrics["coverage"]["ledger_gap_count"] = int(ledger_info.get("gap_count") or 0)
    lead_agent = next((a for a in agents if a.get("role") == "lead"), {})
    conv = convergence_assessment(
        facts, require_record_review=require_record_review,
        code_files_total=len(code_files), code_files_read=len(read_code),
        threshold=float(cfg.get("convergence_coverage_threshold", 0.6) or 0.0),
        critic_done=any(a.get("role") == "critic" and a.get("state") == "completed" for a in agents),
        stagnant_steps=int((lead_agent.get("telemetry") or {}).get("stagnant_steps_peak") or 0),
        stagnant_required=int(cfg.get("convergence_stagnant_steps", 3) or 0),
    )
    metrics["convergence"] = conv
    markdown = _render_markdown(status, stop_reason, lead_summary, buckets, metrics, all_q, plan_items)
    return {
        "schema_version": "agentloop.report.v1",
        "run_id": run_id,
        "status": status,
        "stop_reason": stop_reason,
        "goal": run.get("goal") or "",
        "source_digest": run.get("source_digest"),
        "backend": run.get("backend"),
        "model": run.get("model"),
        "harness": run.get("harness") or {},
        "lead_summary": lead_summary,
        "findings": {
            "confirmed": buckets["confirmed"],
            "needs_validation": buckets["needs_validation"],
            "unverified_candidates": buckets["unverified"],
            "rejected": buckets["rejected"],
            "needs_tiebreak": buckets["needs_tiebreak"],
        },
        "plan_items": plan_items,
        "open_questions": all_q,
        "coverage": metrics["coverage"],
        "coverage_ledger": ledger_info,
        "phase_obligations": po_brief,
        "convergence": conv,
        "metrics": metrics,
        "markdown": markdown,
    }


def _render_markdown(status: str, stop_reason: str | None, lead_summary: str, buckets: dict, m: dict, all_q: list | None = None, plan_items: list | None = None) -> str:
    lines = [
        "# Agent Loop 子代理审计报告",
        "",
        f"- 终态：`{status}`" + (f"（{stop_reason}）" if stop_reason else ""),
        f"- 子代理实例：{m['agents_total']} 个（最大委派深度 {m['max_depth']}），Token 合计 {m['tokens']['total']}，引用门禁拦截 {m['citation_rejections']} 次",
        f"- 代码文件精读覆盖：{m['coverage']['code_files_read']}/{m['coverage']['code_files_total']}（{m['coverage']['coverage_pct']}%），依据实际 `read_code_slice` 账本",
        f"- 收敛评估：converged={m.get('convergence', {}).get('converged')}（{', '.join(m.get('convergence', {}).get('reasons') or [])}）",
        (
            "- 阶段义务："
            f"侦察={m.get('phase_obligations', {}).get('recon', '—')} · "
            f"覆盖复盘={m.get('phase_obligations', {}).get('critic', '—')} · "
            f"独立终验={m.get('phase_obligations', {}).get('final_verify', '—')}"
            f"（未完成：{', '.join(m.get('phase_obligations', {}).get('open_phases') or []) or '无'}）"
        ),
        f"- Lead 总结：{lead_summary or '—'}",
        "",
    ]
    lg = m.get("coverage_ledger") or {}
    if lg:
        if not lg.get("valid"):
            errs = lg.get("errors") or []
            err_text = "；".join(
                f"{e.get('code')}: {str(e.get('detail') or '')[:120]}" for e in errs[:3]
            )
            line = f"- 覆盖账本校验：未通过（{lg.get('error_count', 0)} 项不一致）" + (f"：{err_text}" if err_text else "")
        elif lg.get("complete"):
            line = "- 覆盖账本校验：通过（全部代码文件已精读）"
        else:
            line = f"- 覆盖账本校验：通过（覆盖不完整：{lg.get('gap_count', 0)} 个未精读文件缺口，已如实计入边界）"
        if lg.get("warning_count"):
            line += f"；警告 {lg.get('warning_count')} 项"
        lines.insert(5, line)
    sections = [
        ("confirmed", "双重复核确认（candidate_review + record_review 静态确认；动态结论见各项 runtime_validated）"),
        ("needs_validation", "复核未决（needs_validation，缺上游/可达性观察）"),
        ("unverified", "未完成独立双门复核候选（禁止计入 confirmed）"),
        ("rejected", "已被独立复核驳回（rejected）"),
        ("needs_tiebreak", "同门裁决冲突待独立仲裁（needs_tiebreak）"),
    ]
    for key, heading in sections:
        lines += [f"## {heading}（{len(buckets[key])}）", ""]
        if not buckets[key]:
            lines += ["无。", ""]
            continue
        for item in buckets[key]:
            cites = ", ".join(f"{c['file']}:{c['line_start']}-{c['line_end']}" for c in item["citations"])
            lines.append(f"- **{item['title']}**（`{item['fact_id']}`，{item.get('cwe') or ''} {item.get('severity') or ''}）— {cites}")
            lines.append(f"  - {item['detail']}")
            if item.get("verdict"):
                lines.append(f"  - 复核理由：{item['verdict']['detail']}")
            rt_line = f"  - 运行时验证：`runtime_validated={'true' if item.get('runtime_validated') else 'false'}`"
            if item.get("runtime_verification"):
                rvi = item["runtime_verification"]
                rt_line += f"（最近运行时裁决 `{rvi.get('verdict')}`，result_artifact `{str(rvi.get('result_artifact') or '')[:16]}`）"
            lines.append(rt_line)
        lines.append("")
    if plan_items:
        lines += [f"## 审计计划账本（{sum(1 for it in plan_items if it.get('status') == 'open')} open / {len(plan_items)} 项）", ""]
        for it in plan_items:
            lines.append(f"- [{it.get('status')}] `{it.get('id')}` {it.get('text')}")
        lines.append("")
    if all_q:
        lines += [f"## 未决问题（{sum(1 for q in all_q if q.get('status') == 'open')} open / {len(all_q)} 项）", ""]
        for q in all_q:
            lines.append(f"- [{q.get('status')}] `{q.get('question_id')}` {q.get('question')}" + (f"（owner: {q.get('owner')}）" if q.get("owner") else ""))
        lines.append("")
    unread = m["coverage"]["unread_code_files"]
    lines += [
        "## 边界与限制",
        "",
        f"- 未精读源码文件：{', '.join(unread) if unread else '无'}",
        "- `confirmed` 表示独立 verifier/record_verifier 双门静态裁决为 supported；`runtime_validated=true` 则只来自独立 reproducer 角色调用代码沙箱差分工具后写入的最新 `runtime_verification` 事实（漏洞版 trace 命中全部引用区间 + 修复版非崩溃负对照不触发），两者口径分开披露。",
        "- 运行时差分证据保存在各 run 的 `artifacts/` 内容寻址目录（含 PoC 脚本、负对照补丁、stdout/stderr、attestation receipt 与 trace），可按报告中的 artifact sha256 经 `/api/runs/{id}/artifact/{sha256}` 核验。",
        "- `assumption_space_exhaustiveness` 固定为 `not_proven`：覆盖已审文件不等于证明威胁假设空间完备。",
        "",
    ]
    return "\n".join(lines)
