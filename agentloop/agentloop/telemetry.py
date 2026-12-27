"""HR1: telemetry aggregation helpers (pure over agent node dicts)."""
from __future__ import annotations


def aggregate_agent_telemetry(agents: list[dict]) -> dict:
    peak_by_role: dict[str, int] = {}
    archived = compactions = budget_hits = model_calls = pack_truncated = 0
    for a in agents:
        role = a.get("role", "unknown")
        tel = a.get("telemetry") or {}
        peak_by_role[role] = max(peak_by_role.get(role, 0), int(tel.get("context_tokens_peak") or 0))
        archived += int(tel.get("archived_tool_results") or 0)
        compactions += int(tel.get("compactions") or 0)
        budget_hits += int(tel.get("context_budget_hits") or 0)
        model_calls += int(tel.get("model_calls") or 0)
        pack_truncated += int(tel.get("context_pack_truncated") or 0)
    return {
        "context_tokens_peak_by_role": peak_by_role,
        "archived_tool_results": archived,
        "compactions": compactions,
        "context_budget_hits": budget_hits,
        "context_budget_hit_rate": round(budget_hits / model_calls, 4) if model_calls else 0.0,
        "context_pack_truncated": pack_truncated,
    }
