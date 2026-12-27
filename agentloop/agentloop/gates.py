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
        return "confirmed" if dec == "supported" else ("rejected" if dec == "rejected" else "needs_validation")
    if tier2 is not None:
        dec = (tier2.get("meta") or {}).get("decision")
        if dec == "supported":
            return "confirmed"
        if dec == "rejected":
            return "rejected"
        return "needs_validation"
    if tier1 is None:
        return "unverified"
    dec = (tier1.get("meta") or {}).get("decision")
    if dec == "rejected":
        return "rejected"
    if dec == "unresolved":
        return "needs_validation"
    return "pending_record"


def review_obligations(all_facts: list[dict], require_record_review: bool = True) -> dict:
    """Compute open review obligations from graph facts (never from Lead prose).

    A candidate settles its review obligation when that gate has issued a verdict
    (supported / rejected / unresolved). Unresolved stays `needs_validation` and is
    reported honestly as a residual rather than endlessly re-spawned.
    """
    cand_review: list[dict] = []
    rec_review: list[dict] = []
    settled = {"confirmed": 0, "rejected": 0, "needs_validation": 0}
    for n in all_facts:
        if n.get("fact_type") != "candidate":
            continue
        st = evaluate_candidate(n, all_facts, require_record_review)
        if st == "unverified":
            cand_review.append({"candidate_fact_id": n["id"], "role": "verifier", "title": str(n.get("title") or "")[:80]})
        elif st == "pending_record" and require_record_review:
            rec_review.append({"candidate_fact_id": n["id"], "role": "record_verifier", "title": str(n.get("title") or "")[:80]})
        elif st in settled:
            settled[st] += 1
    return {
        "candidate_review": cand_review,
        "record_review": rec_review,
        "total_open": len(cand_review) + len(rec_review),
        "settled": settled,
    }


def obligations_brief(all_facts: list[dict], require_record_review: bool = True) -> dict:
    obs = review_obligations(all_facts, require_record_review)
    c_ids = [x["candidate_fact_id"] for x in obs["candidate_review"]]
    r_ids = [x["candidate_fact_id"] for x in obs["record_review"]]
    out = {
        "unverified_count": len(c_ids),
        "pending_record_count": len(r_ids),
        "unverified_sample_ids": c_ids[:4],
        "pending_record_sample_ids": r_ids[:4],
    }
    if c_ids or r_ids:
        out["hint"] = "调用 spawn_reviewers 由代码自动按门派发小批量独立复核，无需手工拼 context_fact_ids。"
    return out
