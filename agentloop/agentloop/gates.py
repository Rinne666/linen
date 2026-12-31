"""Pure review-gate projections shared by graph, runtime, report and process view.

Kept dependency-free so GraphStore can derive candidate statuses without importing
the agent loop (which imports GraphStore).
"""
from __future__ import annotations

REVIEW_GATES = ("candidate_review", "record_review")
FINAL_REVIEW_GATE = "final_review"
PHASE_ORDER = ("recon", "critic", "final_verify")
PHASE_LABELS = {"recon": "侦察", "critic": "覆盖复盘", "final_verify": "独立终验"}


def normalize_gate(gate, author_role: str = "") -> str:
    """Resolve a verdict fact's effective gate (legacy verdicts may predate meta.gate)."""
    raw = str(gate or "").strip()
    if raw:
        return raw
    if author_role == "record_verifier":
        return "record_review"
    if author_role == "final_verifier":
        return FINAL_REVIEW_GATE
    return "candidate_review"


def candidate_review_pair(candidate_id: str, verdict_nodes: list[dict]) -> tuple[dict | None, dict | None]:
    """Return (latest candidate_review verdict, latest record_review verdict) for a candidate.

    Post-confirmation ``final_review`` verdicts (final_verifier) are deliberately
    excluded: they verify the *record* after both static gates and never flip the
    candidate's dual-gate status.
    """
    tier1 = None
    tier2 = None
    ordered = sorted(verdict_nodes, key=lambda v: (v.get("seq") or 0, v.get("id") or ""))
    for v in ordered:
        if v.get("fact_type") != "verdict":
            continue
        meta = v.get("meta") or {}
        if meta.get("target_fact_id") != candidate_id:
            continue
        gate = normalize_gate(meta.get("gate"), v.get("author_role") or "")
        if gate == "record_review":
            tier2 = v
        elif gate == "candidate_review":
            tier1 = v
    return tier1, tier2


def _gate_of(v: dict) -> str:
    meta = v.get("meta") or {}
    return normalize_gate(meta.get("gate"), v.get("author_role") or "")


def gate_verdicts(candidate_id: str, all_facts: list[dict], gate: str) -> list[dict]:
    """Ordered verdict facts for one candidate at one gate."""
    out = [
        f for f in all_facts
        if f.get("fact_type") == "verdict"
        and (f.get("meta") or {}).get("target_fact_id") == candidate_id
        and _gate_of(f) == gate
    ]
    return sorted(out, key=lambda v: (v.get("seq") or 0, v.get("id") or ""))


def verdict_conflicts(candidate_id: str, all_facts: list[dict]) -> list[dict]:
    """Detect conflicting supported/rejected verdicts within the same gate (MA3).

    A gate that has BOTH a supported and a rejected verdict on record is in
    conflict until the latest verdict explicitly arbitrates it
    (``meta.arbitrates_fact_id`` set by an independent tiebreak re-review).
    """
    conflicts: list[dict] = []
    for gate in ("candidate_review", "record_review"):
        hist = gate_verdicts(candidate_id, all_facts, gate)
        if not hist:
            continue
        decisions = [(v.get("meta") or {}).get("decision") for v in hist]
        if "supported" in decisions and "rejected" in decisions:
            latest = hist[-1]
            latest_dec = (latest.get("meta") or {}).get("decision")
            arb = (latest.get("meta") or {}).get("arbitrates_fact_id")
            opposite = [v["id"] for v in hist[:-1] if (v.get("meta") or {}).get("decision") != latest_dec]
            conflicts.append({
                "gate": gate,
                "latest_verdict_id": latest["id"],
                "latest_decision": latest_dec,
                "conflicting_verdict_ids": opposite,
                "arbitrates_fact_id": arb,
                "resolved": bool(arb),
            })
    return conflicts


def evaluate_candidate(candidate: dict, all_facts: list[dict], require_record_review: bool = True) -> str:
    """Derive candidate status from immutable verdict facts."""
    cid = candidate["id"]
    verdicts = [f for f in all_facts if f.get("fact_type") == "verdict"]
    tier1, tier2 = candidate_review_pair(cid, verdicts)
    if not require_record_review:
        active = tier2 or tier1
        if active is None:
            return "unverified"
        dec = (active.get("meta") or {}).get("decision")
        base = "confirmed" if dec == "supported" else ("rejected" if dec == "rejected" else "needs_validation")
    elif tier2 is not None:
        dec = (tier2.get("meta") or {}).get("decision")
        base = "confirmed" if dec == "supported" else ("rejected" if dec == "rejected" else "needs_validation")
    elif tier1 is None:
        base = "unverified"
    else:
        dec = (tier1.get("meta") or {}).get("decision")
        if dec == "rejected":
            base = "rejected"
        elif dec == "unresolved":
            base = "needs_validation"
        else:
            base = "pending_record"
    # MA3: an unresolved same-gate supported<->rejected flip never settles state.
    conflicts = verdict_conflicts(cid, all_facts)
    if not require_record_review:
        conflicts = [c for c in conflicts if c["gate"] == "candidate_review"]
    if any(not c["resolved"] for c in conflicts):
        return "needs_tiebreak"
    return base


def _latest_final_verdicts(all_facts: list[dict]) -> dict[str, dict]:
    """Latest *effective* post-confirmation final_review verdict per candidate.

    A final_review verdict only counts when it is newer (higher seq) than the
    candidate's latest candidate_review/record_review verdict: a final verdict
    that predates a later static-gate verdict (e.g. a re-review) is stale and
    must not satisfy the final_verify obligation for the new static state.
    """
    ordered = sorted(
        (f for f in all_facts if f.get("fact_type") == "verdict"),
        key=lambda n: (n.get("seq") or 0, n.get("id") or ""),
    )
    latest_static: dict[str, float] = {}
    for v in ordered:
        meta = v.get("meta") or {}
        tid = str(meta.get("target_fact_id") or "")
        gate = normalize_gate(meta.get("gate"), v.get("author_role") or "")
        if tid and gate in REVIEW_GATES:
            latest_static[tid] = float(v.get("seq") or 0)
    out: dict[str, dict] = {}
    for v in ordered:
        meta = v.get("meta") or {}
        if normalize_gate(meta.get("gate"), v.get("author_role") or "") != FINAL_REVIEW_GATE:
            continue
        tid = str(meta.get("target_fact_id") or "")
        if not tid:
            continue
        if float(v.get("seq") or 0) <= latest_static.get(tid, -1.0):
            continue
        out[tid] = v
    return out


def review_obligations(all_facts: list[dict], require_record_review: bool = True) -> dict:
    """Compute open review obligations from graph facts (never from Lead prose).

    A candidate settles its review obligation when that gate has issued a verdict
    (supported / rejected / unresolved). Unresolved stays `needs_validation` and is
    reported honestly as a residual rather than endlessly re-spawned.

    ``final_review`` adds a post-confirmation obligation: every statically
    confirmed candidate needs one independent ``final_verifier`` verdict
    (final verification / 终验). A final verdict settles the obligation whether it
    is supported (verified), rejected, or unresolved; it never changes the
    dual-gate static status.
    """
    cand_review: list[dict] = []
    rec_review: list[dict] = []
    final_review: list[dict] = []
    tiebreak: list[dict] = []
    final_by_cand = _latest_final_verdicts(all_facts)
    settled = {"confirmed": 0, "rejected": 0, "needs_validation": 0}
    for n in all_facts:
        if n.get("fact_type") != "candidate":
            continue
        st = evaluate_candidate(n, all_facts, require_record_review)
        if st == "needs_tiebreak":
            conflict = next(
                (c for c in verdict_conflicts(n["id"], all_facts) if not c["resolved"]),
                {},
            )
            tiebreak.append({
                "candidate_fact_id": n["id"], "role": "verifier", "title": str(n.get("title") or "")[:80],
                "gate": conflict.get("gate"), "conflict_verdict_id": conflict.get("latest_verdict_id"),
                "conflicting_verdict_ids": conflict.get("conflicting_verdict_ids") or [],
            })
        elif st == "unverified":
            cand_review.append({"candidate_fact_id": n["id"], "role": "verifier", "title": str(n.get("title") or "")[:80]})
        elif st == "pending_record" and require_record_review:
            rec_review.append({"candidate_fact_id": n["id"], "role": "record_verifier", "title": str(n.get("title") or "")[:80]})
        elif st in settled:
            settled[st] += 1
            if st == "confirmed" and n["id"] not in final_by_cand:
                final_review.append({
                    "candidate_fact_id": n["id"], "role": "final_verifier",
                    "title": str(n.get("title") or "")[:80], "gate": FINAL_REVIEW_GATE,
                })
    return {
        "candidate_review": cand_review,
        "record_review": rec_review,
        "final_review": final_review,
        "tiebreak": tiebreak,
        "total_open": len(cand_review) + len(rec_review) + len(final_review) + len(tiebreak),
        "settled": settled,
    }


def obligations_brief(all_facts: list[dict], require_record_review: bool = True) -> dict:
    obs = review_obligations(all_facts, require_record_review)
    c_ids = [x["candidate_fact_id"] for x in obs["candidate_review"]]
    r_ids = [x["candidate_fact_id"] for x in obs["record_review"]]
    f_ids = [x["candidate_fact_id"] for x in obs["final_review"]]
    t_ids = [x["candidate_fact_id"] for x in obs["tiebreak"]]
    out = {
        "unverified_count": len(c_ids),
        "pending_record_count": len(r_ids),
        "final_review_count": len(f_ids),
        "needs_tiebreak_count": len(t_ids),
        "unverified_sample_ids": c_ids[:4],
        "pending_record_sample_ids": r_ids[:4],
        "final_review_sample_ids": f_ids[:4],
        "needs_tiebreak_sample_ids": t_ids[:4],
    }
    if c_ids or r_ids or f_ids or t_ids:
        out["hint"] = "调用 spawn_reviewers 由代码自动按门派发小批量独立复核，无需手工拼 context_fact_ids。"
    return out


# ---------------------------------------------------------------------------
# Phase obligations (deterministic projections over graph facts)
# ---------------------------------------------------------------------------

def phase_obligation_definitions() -> list[dict]:
    """Static definitions of the code-enforced audit phases (used for graph nodes)."""
    return [
        {
            "phase": "recon", "label": PHASE_LABELS["recon"], "title": "阶段义务 · 侦察",
            "detail": "要求在猎查之前至少完成一次 role='recon' 侦察并产出带逐字源码引用的 observation 事实；"
                      "缺少侦察时 finish 会被拒绝（显式 residual_risk=true 除外）。",
        },
        {
            "phase": "critic", "label": PHASE_LABELS["critic"], "title": "阶段义务 · 覆盖复盘",
            "detail": "要求至少完成一次 role='critic' 覆盖复盘并提交 coverage 事实（对照真实读码账本与覆盖缺口）；"
                      "缺少 critic 复盘时 finish 会被拒绝（显式 residual_risk=true 除外）。",
        },
        {
            "phase": "final_verify", "label": PHASE_LABELS["final_verify"], "title": "阶段义务 · 独立终验",
            "detail": "要求每条通过双门成为 confirmed 的候选都获得一次独立的 final_verifier 终验裁决 "
                      "(gate=final_review)；终验与初核/终核分开，缺少终验时 finish 会被拒绝（显式 residual_risk=true 除外）。"
                      "没有 confirmed 候选时本阶段视为无需终验（记 met/vacuous）。",
        },
    ]


def phase_obligations(all_facts: list[dict], require_record_review: bool = True) -> dict:
    """Deterministic phase obligations derived from real graph evidence (never Lead prose).

    Phases:
    - ``recon``: at least one cited observation fact authored by a role='recon' subagent.
    - ``critic``: at least one ``coverage`` fact authored by a role='critic' subagent.
    - ``final_verify``: every statically ``confirmed`` candidate has a final_review
      verdict from an independent final_verifier subagent. Vacuously met when there
      is no confirmed candidate.

    ``phase_obligation`` graph nodes are declarations only and never satisfy (or
    participate in) these projections.
    """
    recon_evidence = sorted(
        (f for f in all_facts
         if f.get("fact_type") == "observation" and f.get("author_role") == "recon"),
        key=lambda n: (n.get("seq") or 0, n.get("id") or ""),
    )
    critic_evidence = sorted(
        (f for f in all_facts
         if f.get("fact_type") == "coverage" and f.get("author_role") == "critic"),
        key=lambda n: (n.get("seq") or 0, n.get("id") or ""),
    )
    confirmed = sorted(
        (c for c in all_facts
         if c.get("fact_type") == "candidate"
         and evaluate_candidate(c, all_facts, require_record_review) == "confirmed"),
        key=lambda n: (n.get("seq") or 0, n.get("id") or ""),
    )
    final_by_cand = _latest_final_verdicts(all_facts)
    missing = [c["id"] for c in confirmed if c["id"] not in final_by_cand]
    verified = [
        c["id"] for c in confirmed
        if c["id"] in final_by_cand
        and str(((final_by_cand[c["id"]].get("meta") or {}).get("decision") or "")) == "supported"
    ]
    final_evidence = [final_by_cand[c["id"]]["id"] for c in confirmed if c["id"] in final_by_cand]
    final_verdicts = [
        final_by_cand[c["id"]] for c in confirmed if c["id"] in final_by_cand
    ]
    phases = {
        "recon": {
            "phase": "recon", "label": PHASE_LABELS["recon"],
            "met": bool(recon_evidence), "status": "met" if recon_evidence else "open",
            "evidence_fact_ids": [f["id"] for f in recon_evidence[-4:]],
            "evidence_count": len(recon_evidence),
        },
        "critic": {
            "phase": "critic", "label": PHASE_LABELS["critic"],
            "met": bool(critic_evidence), "status": "met" if critic_evidence else "open",
            "evidence_fact_ids": [f["id"] for f in critic_evidence[-4:]],
            "evidence_count": len(critic_evidence),
        },
        "final_verify": {
            "phase": "final_verify", "label": PHASE_LABELS["final_verify"],
            "met": not missing, "status": "met" if not missing else "open",
            "vacuous": not confirmed,
            "required_count": len(confirmed), "verified_count": len(verified),
            "settled_count": len(final_evidence),
            "missing_candidate_ids": missing[:12],
            "evidence_fact_ids": final_evidence[:8],
            "evidence": [
                {
                    "candidate_fact_id": c["id"],
                    "fact_id": final_by_cand[c["id"]]["id"],
                    "decision": (final_by_cand[c["id"]].get("meta") or {}).get("decision"),
                }
                for c in confirmed if c["id"] in final_by_cand
            ],
        },
    }
    open_phases = [p for p in PHASE_ORDER if not phases[p]["met"]]
    return {
        **phases,
        "phase_order": list(PHASE_ORDER),
        "open_phases": open_phases,
        "total_open": len(open_phases),
        "all_met": not open_phases,
        "final_review_verdict_ids": [v["id"] for v in final_verdicts],
    }


def phase_obligations_brief(all_facts: list[dict], require_record_review: bool = True) -> dict:
    po = phase_obligations(all_facts, require_record_review)
    return {
        "recon": po["recon"]["status"],
        "critic": po["critic"]["status"],
        "final_verify": po["final_verify"]["status"],
        "open_phases": list(po["open_phases"]),
        "total_open": po["total_open"],
        "all_met": po["all_met"],
        "final_verify_required_count": po["final_verify"]["required_count"],
        "final_verify_verified_count": po["final_verify"]["verified_count"],
        "final_verify_missing_count": len(po["final_verify"]["missing_candidate_ids"]),
    }


# ---------------------------------------------------------------------------
# LH3: long-horizon plan / open-question ledgers (pure projections over facts)
# ---------------------------------------------------------------------------

def latest_plan_items(all_facts: list[dict]) -> list[dict]:
    plans = sorted(
        (f for f in all_facts if f.get("fact_type") == "plan"),
        key=lambda f: (f.get("seq") or 0, f.get("id") or ""),
    )
    if not plans:
        return []
    items = (plans[-1].get("meta") or {}).get("items")
    return [it for it in (items or []) if isinstance(it, dict)]


def open_plan_items(all_facts: list[dict]) -> list[dict]:
    return [it for it in latest_plan_items(all_facts) if str(it.get("status") or "open") == "open"]


def latest_questions(all_facts: list[dict]) -> list[dict]:
    latest: dict[str, dict] = {}
    ordered = sorted(
        (f for f in all_facts if f.get("fact_type") == "open_question"),
        key=lambda f: (f.get("seq") or 0, f.get("id") or ""),
    )
    for f in ordered:
        meta = f.get("meta") or {}
        qid = str(meta.get("question_id") or f.get("id"))
        latest[qid] = {
            "question_id": qid,
            "question": str(f.get("detail") or f.get("title") or ""),
            "owner": meta.get("owner") or "",
            "status": str(meta.get("status") or "open"),
            "fact_id": f.get("id"),
        }
    return list(latest.values())


def open_questions(all_facts: list[dict]) -> list[dict]:
    return [q for q in latest_questions(all_facts) if q.get("status") == "open"]


# ---------------------------------------------------------------------------
# LH4: convergence assessment (pure projection; reasons explain non-convergence)
# ---------------------------------------------------------------------------

def convergence_assessment(
    all_facts: list[dict], *, require_record_review: bool = True,
    code_files_total: int = 0, code_files_read: int = 0,
    threshold: float = 0.6, critic_done: bool = False,
    stagnant_steps: int = 0, stagnant_required: int = 3,
) -> dict:
    obs = review_obligations(all_facts, require_record_review)
    coverage_pct = round(100.0 * code_files_read / code_files_total, 2) if code_files_total else 100.0
    open_plan = open_plan_items(all_facts)
    open_q = open_questions(all_facts)
    reasons: list[str] = []
    if obs["total_open"] > 0:
        reasons.append(f"review_obligations_open={obs['total_open']}")
    else:
        reasons.append("review_obligations_clear")
    if open_plan:
        reasons.append(f"open_plan_items={len(open_plan)}")
    if open_q:
        reasons.append(f"open_questions={len(open_q)}")
    if threshold > 0 and coverage_pct < threshold * 100:
        reasons.append(f"coverage_below_threshold={coverage_pct}<{round(threshold * 100, 2)}")
    if not critic_done:
        reasons.append("critic_not_completed")
    if stagnant_required > 0 and stagnant_steps < stagnant_required:
        reasons.append(f"stagnant_steps={stagnant_steps}<{stagnant_required}")
    converged = (
        obs["total_open"] == 0 and not open_plan and not open_q
        and (threshold <= 0 or coverage_pct >= threshold * 100)
        and critic_done
        and (stagnant_required <= 0 or stagnant_steps >= stagnant_required)
    )
    return {
        "converged": converged,
        "can_finish": converged,
        "obligations_open": obs["total_open"],
        "coverage_pct": coverage_pct,
        "coverage_threshold_pct": round(threshold * 100, 2),
        "critic_done": critic_done,
        "open_plan_items": len(open_plan),
        "open_questions": len(open_q),
        "stagnant_steps": stagnant_steps,
        "stagnant_required": stagnant_required,
        "reasons": reasons,
    }
