"""Pure review-gate projections shared by graph, runtime, report and process view.

Kept dependency-free so GraphStore can derive candidate statuses without importing
the agent loop (which imports GraphStore).
"""
from __future__ import annotations


def candidate_review_pair(candidate_id: str, verdict_nodes: list[dict]) -> tuple[dict | None, dict | None]:
    """Return (latest candidate_review verdict, latest record_review verdict) for a candidate."""
    tier1 = None
    tier2 = None
    ordered = sorted(verdict_nodes, key=lambda v: (v.get("seq") or 0, v.get("id") or ""))
    for v in ordered:
        if v.get("fact_type") != "verdict":
            continue
        meta = v.get("meta") or {}
        if meta.get("target_fact_id") != candidate_id:
            continue
        gate = meta.get("gate") or ("record_review" if v.get("author_role") == "record_verifier" else "candidate_review")
        if gate == "record_review" or v.get("author_role") == "record_verifier":
            tier2 = v
        else:
            tier1 = v
    return tier1, tier2


def _gate_of(v: dict) -> str:
    meta = v.get("meta") or {}
    return meta.get("gate") or ("record_review" if v.get("author_role") == "record_verifier" else "candidate_review")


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


def review_obligations(all_facts: list[dict], require_record_review: bool = True) -> dict:
    """Compute open review obligations from graph facts (never from Lead prose).

    A candidate settles its review obligation when that gate has issued a verdict
    (supported / rejected / unresolved). Unresolved stays `needs_validation` and is
    reported honestly as a residual rather than endlessly re-spawned.
    """
    cand_review: list[dict] = []
    rec_review: list[dict] = []
    tiebreak: list[dict] = []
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
    return {
        "candidate_review": cand_review,
        "record_review": rec_review,
        "tiebreak": tiebreak,
        "total_open": len(cand_review) + len(rec_review) + len(tiebreak),
        "settled": settled,
    }


def obligations_brief(all_facts: list[dict], require_record_review: bool = True) -> dict:
    obs = review_obligations(all_facts, require_record_review)
    c_ids = [x["candidate_fact_id"] for x in obs["candidate_review"]]
    r_ids = [x["candidate_fact_id"] for x in obs["record_review"]]
    t_ids = [x["candidate_fact_id"] for x in obs["tiebreak"]]
    out = {
        "unverified_count": len(c_ids),
        "pending_record_count": len(r_ids),
        "needs_tiebreak_count": len(t_ids),
        "unverified_sample_ids": c_ids[:4],
        "pending_record_sample_ids": r_ids[:4],
        "needs_tiebreak_sample_ids": t_ids[:4],
    }
    if c_ids or r_ids or t_ids:
        out["hint"] = "调用 spawn_reviewers 由代码自动按门派发小批量独立复核，无需手工拼 context_fact_ids。"
    return out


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
