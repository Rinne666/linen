"""Project agentloop graph state onto the 8-stage radial audit model + replay frames.

Pure projection layer:
- Live: derives stages, facts, intents, and subagent satellites from current graph nodes.
- Replay: folds the append-only event log in seq order, taking cumulative snapshots at
  disclosure points so a frame at index k physically cannot contain facts or verdicts
  that were only written after that point in real time.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .gates import evaluate_candidate, phase_obligations, phase_obligations_brief, normalize_gate
from .runtime import CODE_EXTS

STAGE_DEFS = [
    ("snapshot", "目标与源码快照", "源码快照", -90, False),
    ("recon", "侦察与架构", "侦察与架构", -45, False),
    ("coverage", "覆盖计划", "覆盖计划", 0, False),
    ("hunt", "分波狩猎", "分波狩猎", 45, False),
    ("critic", "覆盖复盘", "覆盖复盘", 90, False),
    ("candidate_review", "候选复核", "候选复核", 135, True),
    ("record_review", "独立记录复核", "记录复核", 180, True),
    ("report", "报告与产物", "报告与产物", 225, False),
]

# Must mirror STAGES.factTypes / intentTypes in audit-radial.js (including our snapshot extension).
STAGE_FACT_TYPES = {
    "snapshot": ["source_snapshot"],
    "recon": ["architecture_map", "skill_recon", "recon_summary", "phase_recon"],
    "coverage": ["skill_scope_plan", "coverage_plan", "coverage_unit", "coverage_gap", "consumer_chain_plan"],
    "hunt": ["candidate_finding", "hypothesis", "hypothesis_batch", "chain_beacon", "ledger_claim", "ledger_refutation"],
    "critic": ["coverage_critic", "phase_critic"],
    "candidate_review": ["finding_record"],
    "record_review": ["finding_replacement", "finding_verified", "finding_dropped", "reproduction", "negative_control",
                       "final_verification", "phase_final_verify"],
    "report": ["skill_audit_summary", "audit_summary"],
}
PHASE_RADIAL_TYPES = {
    "recon": "phase_recon",
    "critic": "phase_critic",
    "final_verify": "phase_final_verify",
}
STAGE_INTENT_TYPES = {
    "snapshot": [],
    "recon": ["skill-recon", "recon"],
    "coverage": [],
    "hunt": ["hunt"],
    "critic": ["coverage-critic"],
    "candidate_review": ["verify-candidate"],
    "record_review": ["verify-record", "reproduction"],
    "report": ["complete"],
}

ROLE_LABEL = {
    "lead": "主控", "recon": "侦察", "hunter": "猎查", "trace": "追踪",
    "verifier": "初核", "record_verifier": "终核", "final_verifier": "终验",
    "critic": "复盘", "reproducer": "复现",
}

ROLE_STAGE = {
    "recon": "recon",
    "hunter": "hunt",
    "trace": "hunt",
    "critic": "critic",
    "verifier": "candidate_review",
    "record_verifier": "record_review",
    "final_verifier": "record_review",
    "reproducer": "record_review",
}


def clean_mission(m: str) -> str:
    import re
    return re.sub(r"\s+", " ", re.sub(r"(ROLE_STAGE:[a-z-]+|trace_symbol:[A-Za-z0-9_]+)\s*", "", str(m or ""))).strip()


def radial_fact_type(node: dict, phases: dict | None = None) -> tuple[str, str | None, str | None]:
    """Return (radial_type, verdict, verdict_label) compatible with STAGES & outcome rules."""
    ft = node.get("fact_type")
    meta = node.get("meta") or {}
    role = node.get("author_role") or ""

    if ft == "source_snapshot":
        return "source_snapshot", None, "冻结"
    if ft == "phase_obligation":
        phase = str(meta.get("phase") or "")
        rtype = PHASE_RADIAL_TYPES.get(phase, "phase_obligation")
        info = (phases or {}).get(phase) if isinstance(phases, dict) else None
        if isinstance(info, dict):
            met = bool(info.get("met"))
            if met and info.get("vacuous"):
                return rtype, "vacuous", "无需终验"
            return rtype, ("verified" if met else "pending"), ("已完成" if met else "待完成")
        return rtype, None, "阶段义务"
    if ft == "observation":
        return ("architecture_map", None, "侦察") if role == "recon" else ("hypothesis", None, "追踪")
    if ft == "coverage":
        return "coverage_critic", None, "覆盖复盘"
    if ft == "coverage_unit":
        return "coverage_unit", None, "覆盖账本"
    if ft == "candidate":
        return "candidate_finding", None, (meta.get("severity") or "候选")
    if ft == "runtime_verification":
        ok = bool(meta.get("runtime_validated"))
        rv = meta.get("verdict") or ""
        label = "运行时确认" if ok else ("沙箱不可用" if rv == "sandbox_unavailable" else "运行时未通过")
        return "reproduction", ("verified" if ok else "needs_validation"), label
    if ft == "verdict":
        gate = normalize_gate(meta.get("gate"), role)
        dec = meta.get("decision")
        if gate == "final_review":
            if dec == "supported":
                return "final_verification", "final_verified", "终验通过"
            if dec == "rejected":
                return "final_verification", "final_rejected", "终验驳回"
            return "final_verification", "final_unresolved", "终验未决"
        if gate == "record_review":
            if dec == "supported":
                return "finding_verified", "verified", "终审确认"
            if dec == "rejected":
                return "finding_dropped", "rejected", "终审驳回"
            return "finding_replacement", "needs_validation", "终审未决"
        # candidate_review
        if dec == "supported":
            return "finding_record", "supported", "初核通过"
        if dec == "rejected":
            return "finding_record", "not_supported", "初核驳回"
        return "finding_record", "needs_validation", "初核未决"
    if ft == "plan":
        return "coverage_plan", None, "审计计划"
    if ft == "open_question":
        return "coverage_gap", None, "未决问题"
    if ft == "summary":
        return "skill_audit_summary", None, "报告"
    return "note", None, "记录"


def _phase_obligation_description(node: dict, info: dict) -> str:
    base = str(node.get("detail") or node.get("title") or "")
    if info.get("met") and info.get("vacuous"):
        status = "无需终验（当前没有 confirmed 候选）"
    else:
        status = "已完成（met）" if info.get("met") else "待完成（open）"
    extra = ""
    phase = str(info.get("phase") or "")
    if phase == "recon":
        extra = f"当前依据：{int(info.get('evidence_count') or 0)} 条 recon 观察事实。"
    elif phase == "critic":
        extra = f"当前依据：{int(info.get('evidence_count') or 0)} 条 critic coverage 事实。"
    elif phase == "final_verify":
        extra = (
            f"当前依据：confirmed={int(info.get('required_count') or 0)}，"
            f"已终验={int(info.get('settled_count') or 0)}（verified={int(info.get('verified_count') or 0)}），"
            f"缺终验={len(info.get('missing_candidate_ids') or [])}。"
        )
    return f"{base}\n\n当前状态：{status}。{extra}"


def to_radial_fact(node: dict, phases: dict | None = None) -> dict:
    rtype, verdict, vlabel = radial_fact_type(node, phases)
    meta = dict(node.get("meta") or {})
    title = node.get("title") or node.get("label") or node["id"]
    description = node.get("detail") or title
    status = "triaged"
    derived_status = None
    if node.get("fact_type") == "phase_obligation" and isinstance(phases, dict):
        phase = str(meta.get("phase") or "")
        info = phases.get(phase)
        if isinstance(info, dict):
            description = _phase_obligation_description(node, info)
            status = "met" if info.get("met") else "open"
            meta["phase_status"] = info.get("status")
            meta["phase_met"] = bool(info.get("met"))
    return {
        "id": node["id"],
        "type": rtype,
        "title": title,
        "display_title": title,
        "description": description,
        "verdict": verdict,
        "verdict_label": vlabel,
        "status": status,
        "derived_status": derived_status,
        "evidence": json.dumps(node.get("citations") or [], ensure_ascii=False),
        "proof": {"claim_kind": "agentloop", "attributes": meta},
        "fact_type": node.get("fact_type"),
        "citations": node.get("citations") or [],
        "meta": meta,
        "author_agent_id": node.get("author_agent_id"),
        "author_role": node.get("author_role"),
        "seq": node.get("seq", 0),
    }


def agent_to_intent(a: dict) -> dict:
    r = a.get("role")
    itype = {
        "recon": "recon", "hunter": "hunt", "trace": "hunt", "critic": "coverage-critic",
        "verifier": "verify-candidate", "record_verifier": "verify-record",
        "final_verifier": "verify-record", "reproducer": "reproduction",
    }.get(r)
    return {
        "id": "it_" + a["id"],
        "type": itype,
        "description": clean_mission(a.get("mission")),
        "worker": a["id"],
        "concluded_at": a.get("finished_at"),
        "to_fact_id": a.get("first_fact_id"),
        "to": a.get("first_fact_id"),
    }


def to_subagent(a: dict, produced_fact_ids: list[str]) -> dict:
    r = a.get("role")
    return {
        "id": a["id"],
        "role": r,
        "title": ROLE_LABEL.get(r, r or "子代理"),
        "sub": clean_mission(a.get("mission"))[:14],
        "state": a.get("state", "running"),
        "parent_id": a.get("parent_id"),
        "depth": a.get("depth", 0),
        "stage_id": ROLE_STAGE.get(r),
        "steps": a.get("steps_used", 0),
        "tokens": (a.get("tokens") or {}).get("total", 0),
        "mission": clean_mission(a.get("mission")),
        "summary": (a.get("summary") or "")[:600],
        "error": a.get("error"),
        "files_read": a.get("files_read") or [],
        "fact_ids": produced_fact_ids,
    }


def _stage_state(fact_ids: list[str], rel_intents: list[dict]) -> str:
    running = any(i.get("worker") and not i.get("concluded_at") for i in rel_intents)
    pending = any(not i.get("to_fact_id") and not i.get("concluded_at") for i in rel_intents)
    if running:
        return "running"
    if pending:
        return "pending"
    return "recorded" if fact_ids else "not_recorded"


def build_projection_from_parts(
    goal: str, run_status_radial: str, project_status: str,
    radial_facts: list[dict], intents: list[dict], subagents: list[dict],
    coverage_state: str = "in_progress",
) -> tuple[dict, dict]:
    """Build (project_dict, audit_process_dict) consumed by buildLiveModel."""
    stages = []
    for sid, title, short, angle, diamond in STAGE_DEFS:
        fts = set(STAGE_FACT_TYPES[sid])
        its = set(STAGE_INTENT_TYPES[sid])
        fids = [f["id"] for f in radial_facts if f["type"] in fts]
        iids = [i["id"] for i in intents if i.get("type") in its]
        rel_intents = [i for i in intents if i.get("type") in its]
        state = _stage_state(fids, rel_intents)
        stages.append({
            "id": sid, "title": title, "state": state,
            "fact_ids": fids, "intent_ids": iids,
            "counts": {"facts": len(fids), "tasks": len(iids), "runs": len(iids)},
        })

    proj = {
        "project": {"id": "proj", "title": goal[:32], "status": project_status},
        "facts": radial_facts,
        "intents": intents,
        "subagents": subagents,
    }
    audit = {
        "registered": True,
        "run_status": run_status_radial,
        "coverage_state": coverage_state,
        "coverage_counts": {},  # unresolved outcome driven strictly by verdict/gap facts
        "stages": stages,
        "facts": radial_facts,
        "findings": [],  # never inject candidate ids into confirmed; finding_verified only
        "subagents": subagents,
    }
    return proj, audit


def _coverage_state_for(store, run_id: str, run: dict) -> str:
    manifest = run.get("manifest") or {}
    code_files = {rel for rel in manifest if Path(rel).suffix.lower() in CODE_EXTS}
    read_files, _ = store.coverage_files(run_id)
    read_code = code_files & read_files
    st = run.get("status")
    if st in ("completed", "completed_with_residuals") and len(read_code) == len(code_files):
        return "declared_complete"
    if read_code:
        return "partial" if len(read_code) < len(code_files) else "in_progress"
    return "in_progress"


def _attach_derived_status(radial_facts: list[dict], raw_facts: list[dict], require_record_review: bool) -> None:
    """Expose real derived candidate status without breaking radial JS `status` semantics."""
    cand_by_id = {f["id"]: f for f in raw_facts if f.get("fact_type") == "candidate"}
    for rf in radial_facts:
        raw = cand_by_id.get(rf["id"])
        if raw is not None:
            rf["derived_status"] = evaluate_candidate(raw, raw_facts, require_record_review)


def build_process_payload(store, run_id: str) -> dict | None:
    run = store.get_run(run_id)
    if run is None:
        return None
    agents = store.list_nodes(run_id, "agent")
    facts = store.list_nodes(run_id, "fact")
    facts_by_author: dict[str, list[str]] = {}
    for f in facts:
        facts_by_author.setdefault(f.get("author_agent_id"), []).append(f["id"])

    require_record_review = bool((run.get("config") or {}).get("require_record_review", True))
    phases = phase_obligations(facts, require_record_review)
    radial_facts = [to_radial_fact(f, phases) for f in facts]
    _attach_derived_status(radial_facts, facts, require_record_review)
    intents = []
    subagents = []
    for a in agents:
        if a.get("role") == "lead" or not a.get("parent_id"):
            continue
        fids = facts_by_author.get(a["id"], [])
        a2 = dict(a)
        a2["first_fact_id"] = fids[0] if fids else None
        intents.append(agent_to_intent(a2))
        subagents.append(to_subagent(a, fids))

    run_status_radial = {
        "running": "in_progress", "completed": "completed",
        "completed_with_residuals": "completed_with_residuals",
        "stopped": "stopped", "incomplete": "incomplete",
    }.get(run["status"], run["status"])
    project_status = "active" if run["status"] == "running" else run["status"]
    proj, audit = build_projection_from_parts(
        run["goal"], run_status_radial, project_status, radial_facts, intents, subagents,
        _coverage_state_for(store, run_id, run),
    )
    skill_usage = skill_usage_for_run(store, run_id)
    audit["skills"] = skill_usage
    audit["phase_obligations"] = phase_obligations_brief(facts, require_record_review)
    return {"project": proj, "auditProcess": audit, "skills": skill_usage, "run": {
        "run_id": run_id, "status": run.get("status"), "stop_reason": run.get("stop_reason"),
        "created_at": run.get("created_at"), "finished_at": run.get("finished_at"),
        "backend": run.get("backend"), "model": run.get("model"),
        "max_depth": max((int(a.get("depth") or 0) for a in agents), default=0),
    }}


def skill_usage_for_run(store, run_id: str) -> dict:
    """Skill attribution for one run: catalog loaded at prepare + read_skill(_file) observations."""
    run_dir = Path(store.db_path).parent
    loaded: list[dict] = []
    attribution_file = run_dir / "skills_attribution.json"
    if attribution_file.is_file():
        try:
            raw = json.loads(attribution_file.read_text(encoding="utf-8"))
            for e in raw.get("loaded") or []:
                if isinstance(e, dict) and e.get("name"):
                    loaded.append({"name": str(e["name"]), "source": str(e.get("source") or ""), "description": str(e.get("description") or "")})
        except Exception:
            pass
    used: dict[str, dict] = {}
    events = []
    try:
        events = store.events_since(run_id, 0)
    except Exception:
        events = []
    for ev in events:
        if ev.get("type") == "skill.used":
            p = ev.get("payload") or {}
            if not p.get("ok", True):
                continue
            name = str(p.get("skill") or "")
            if not name:
                continue
            row = used.setdefault(name, {"name": name, "calls": 0, "reads": 0, "files": 0, "agents": [], "last_used": None})
            row["calls"] += 1
            act = str(p.get("action") or "read")
            if act == "file":
                row["files"] += 1
            else:
                row["reads"] += 1
            aid = p.get("agent_id")
            if aid and aid not in row["agents"]:
                row["agents"].append(aid)
            row["last_used"] = max(float(row["last_used"] or 0), float(ev.get("created_at") or 0))
    # Legacy fallback: derive read_skill calls from agent.step tool_calls for runs created before skill.used events.
    if not used:
        for ev in events:
            if ev.get("type") != "agent.step":
                continue
            p = ev.get("payload") or {}
            for tc in p.get("tool_calls") or []:
                nm = tc.get("name")
                if nm not in ("read_skill", "read_skill_file"):
                    continue
                try:
                    a = json.loads(tc.get("arguments") or "{}") if isinstance(tc.get("arguments"), str) else (tc.get("arguments") or {})
                except Exception:
                    a = {}
                skill = str(a.get("name") or "")
                if not skill:
                    continue
                row = used.setdefault(skill, {"name": skill, "calls": 0, "reads": 0, "files": 0, "agents": [], "last_used": None})
                row["calls"] += 1
                row["files" if nm == "read_skill_file" else "reads"] += 1
                aid = p.get("agent_id")
                if aid and aid not in row["agents"]:
                    row["agents"].append(aid)
                row["last_used"] = max(float(row["last_used"] or 0), float(ev.get("created_at") or 0))
    return {"loaded": loaded, "used": sorted(used.values(), key=lambda x: (-int(x.get("calls") or 0), x["name"]))}


def _fmt_clock(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


def build_replay_payload(store, run_id: str, max_frames: int = 96) -> dict | None:
    run = store.get_run(run_id)
    if run is None:
        return None
    events = store.events_since(run_id, 0)
    if not events:
        return {"frames": []}

    t0 = float(run.get("created_at") or events[0]["created_at"])
    t_end = max(float(e["created_at"]) for e in events)
    total_ms = max(1000, int((t_end - t0) * 1000))

    agents: dict[str, dict] = {}
    facts: dict[str, dict] = {}
    run_status = "running"
    raw_frames: list[tuple[dict, str, int]] = []

    def snapshot(seq: int, note: str, ts: float):
        ms = max(0, int((ts - t0) * 1000))
        ordered_raw = sorted(facts.values(), key=lambda x: x.get("seq", 0))
        require_rr = bool((run.get("config") or {}).get("require_record_review", True))
        phases = phase_obligations(ordered_raw, require_rr)
        radial_facts = [to_radial_fact(f, phases) for f in ordered_raw]
        _attach_derived_status(radial_facts, ordered_raw, require_rr)
        intents, subagents = [], []
        for a in sorted(agents.values(), key=lambda x: x.get("seq", 0)):
            if a.get("role") == "lead" or not a.get("parent_id"):
                continue
            a_fids = [f["id"] for f in radial_facts if f.get("author_agent_id") == a["id"]]
            a2 = dict(a)
            a2["first_fact_id"] = a_fids[0] if a_fids else None
            intents.append(agent_to_intent(a2))
            subagents.append(to_subagent(a2, a_fids))
        run_status_radial = "in_progress" if run_status == "running" else run_status
        project_status = "active" if run_status == "running" else run_status
        proj, _ = build_projection_from_parts(
            run["goal"], run_status_radial, project_status, radial_facts, intents, subagents, "in_progress",
        )
        return {
            "t_ms": ms, "clock": _fmt_clock(ms / 1000.0), "total_clock": _fmt_clock(total_ms / 1000.0),
            "summary": note, "progress_pct": max(0, min(100, int((seq / max(1, events[-1]["seq"])) * 100))),
            "project": proj,
        }, note, seq

    raw_frames.append(snapshot(0, "初始化审计中枢", t0))
    for e in events:
        et, p, seq, ts = e["type"], e["payload"], e["seq"], float(e["created_at"])
        if et == "agent.spawned":
            n = dict(p["node"])
            n["seq"] = seq
            agents[n["id"]] = n
            raw_frames.append(snapshot(seq, f"发放子代理：{ROLE_LABEL.get(n.get('role'), n.get('role'))} · {clean_mission(n.get('mission'))[:28]}", ts))
        elif et == "agent.progress":
            aid = p.get("agent_id")
            if aid in agents:
                agents[aid]["steps_used"] = p.get("steps_used", agents[aid].get("steps_used", 0))
                agents[aid]["tokens"] = p.get("tokens", agents[aid].get("tokens"))
        elif et == "agent.finished":
            aid = p.get("agent_id")
            if aid in agents:
                agents[aid]["state"] = p.get("state", "completed")
                agents[aid]["finished_at"] = ts
                agents[aid]["summary"] = p.get("summary", "")
        elif et == "fact.added":
            n = p.get("node")
            if n and n["id"] not in facts:
                n = dict(n)
                n["seq"] = seq
                facts[n["id"]] = n
                raw_frames.append(snapshot(seq, f"事实落账：{str(n.get('title', ''))[:40]}", ts))
        elif et == "run.finished":
            run_status = p.get("status", run_status)
            raw_frames.append(snapshot(seq, f"运行终态：{run_status}", ts))

    # Guarantee final frame reflects the latest DB run status even if run.finished just committed.
    final_status = run["status"]
    if run_status != final_status:
        run_status = final_status
        raw_frames.append(snapshot(events[-1]["seq"], f"运行终态：{run_status}", t_end))

    # De-duplicate consecutive identical disclosure signatures to keep scrubber tight.
    compacted: list[tuple[dict, str, int]] = []
    last_sig = None
    for fr, note, seq in raw_frames:
        pr = fr["project"]
        sig = (len(pr["facts"]), len(pr["subagents"]), tuple((s["id"], s["state"]) for s in pr["subagents"]), run_status if fr is raw_frames[-1][0] else None)
        # Keep frames that change either fact count or subagent roster/states, plus milestones.
        compact_sig = (tuple(f["id"] for f in pr["facts"]), tuple((s["id"], s["state"]) for s in pr["subagents"]))
        if compact_sig == last_sig and fr is not raw_frames[-1][0] and seq != events[-1]["seq"]:
            continue
        last_sig = compact_sig
        compacted.append((fr, note, seq))

    if len(compacted) > max_frames:
        idxs = sorted(set([0, len(compacted) - 1] + [round(i * (len(compacted) - 1) / (max_frames - 1)) for i in range(max_frames)]))
        compacted = [compacted[i] for i in idxs]

    frames = []
    for i, (fr, note, seq) in enumerate(compacted):
        fr = dict(fr)
        fr["stage_title"] = note[:36]
        fr["progress_pct"] = round(((i + 1) / max(1, len(compacted))) * 100)
        frames.append(fr)
    return {"frames": frames, "meta": {"project_id": run_id, "source": "event_log_fold", "total_clock": _fmt_clock(total_ms / 1000.0)}}
