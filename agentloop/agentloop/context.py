"""Deterministic, model-free context-window management for agent loops.

The graph is the durable evidence store; model messages are a volatile working set.
When the estimated prompt grows past the per-agent token budget this module:

1. archives the oldest tool results into content-addressed artifacts and replaces
   them with short trusted placeholders (no untrusted content is re-embedded);
2. if still over budget, truncates long assistant texts in older turns;
3. if still over budget, drops the oldest complete assistant+tool turn groups
   (never splitting an assistant ``tool_calls`` message from its tool replies).

The newest ``keep_recent_tool_turns`` assistant turns, the system prompt and the
initial user mission are never modified. Pure functions except for the optional
``spill`` callback used to persist archived tool output.
"""
from __future__ import annotations

import json
from typing import Callable


def estimate_tokens(messages: list[dict]) -> int:
    """Conservative char/4 token estimate over content + tool_calls (same as backends)."""
    chars = 0
    for m in messages:
        c = m.get("content")
        chars += len(c) if isinstance(c, str) else len(json.dumps(c, ensure_ascii=False, default=str))
        for tc in m.get("tool_calls") or []:
            chars += len(json.dumps(tc, ensure_ascii=False, default=str))
    return max(1, chars // 4)


def _turn_groups(messages: list[dict]) -> list[dict]:
    """Return assistant turn groups: {"assistant": idx, "tools": [idx...], "span": [start, end)}."""
    groups: list[dict] = []
    n = len(messages)
    i = 0
    while i < n:
        m = messages[i]
        if m.get("role") == "assistant":
            j = i + 1
            tools = []
            while j < n and messages[j].get("role") == "tool":
                tools.append(j)
                j += 1
            groups.append({"assistant": i, "tools": tools, "start": i, "end": j})
            i = j
        else:
            i += 1
    return groups


def _placeholder(sha: str | None, original_chars: int) -> str:
    loc = f"sha256={sha}" if sha else "sha256=unavailable"
    return (
        f"[archived tool result: {loc}; original_chars={original_chars}] "
        "Old tool output was removed from the working context to save tokens; "
        "the full run ledger/artifacts still hold it. Re-read a narrow slice with "
        "read_code_slice or query_graph if you need exact lines again."
    )


def trim_messages_for_budget(
    messages: list[dict],
    token_budget: int,
    *,
    spill: Callable[[bytes], str] | None = None,
    keep_recent_tool_turns: int = 3,
    assistant_text_cap: int = 1200,
) -> tuple[list[dict], dict]:
    """Return (new_messages, stats) bounded by ``token_budget`` where possible."""
    budget = max(256, int(token_budget))
    before = estimate_tokens(messages)
    stats = {
        "tokens_before": before, "tokens_after": before,
        "archived_tool_results": 0, "truncated_assistant_messages": 0,
        "dropped_turn_groups": 0, "budget": budget,
    }
    if before <= budget:
        return messages, stats

    out = [dict(m) for m in messages]
    for m in out:
        if isinstance(m.get("tool_calls"), list):
            m["tool_calls"] = list(m["tool_calls"])

    groups = _turn_groups(out)
    keep = max(0, int(keep_recent_tool_turns))
    protected_groups = groups[-keep:] if keep else []
    protected_tool_idx = {idx for g in protected_groups for idx in g["tools"]}
    protected_assistant_idx = {g["assistant"] for g in protected_groups}
    protected_head = {0, 1} if len(out) > 1 else {0}

    # Phase 1: archive old tool outputs (oldest first)
    for g in groups:
        if g in protected_groups:
            continue
        for ti in g["tools"]:
            if ti in protected_tool_idx:
                continue
            content = out[ti].get("content")
            if not isinstance(content, str):
                continue
            if content.startswith("[archived tool result:"):
                continue
            if estimate_tokens(out) <= budget:
                break
            raw = content.encode("utf-8")
            sha = None
            if spill is not None:
                try:
                    sha = spill(raw)
                except Exception:
                    sha = None
            out[ti]["content"] = _placeholder(sha, len(content))
            stats["archived_tool_results"] += 1
        if estimate_tokens(out) <= budget:
            break

    # Phase 2: truncate long assistant texts in old turns
    if estimate_tokens(out) > budget:
        for g in groups:
            if g in protected_groups:
                continue
            ai = g["assistant"]
            if ai in protected_assistant_idx or ai in protected_head:
                continue
            c = out[ai].get("content")
            if isinstance(c, str) and len(c) > assistant_text_cap:
                out[ai]["content"] = c[:assistant_text_cap] + "\n...[older assistant text truncated by context budget]"
                stats["truncated_assistant_messages"] += 1
                if estimate_tokens(out) <= budget:
                    break

    # Phase 3: drop oldest complete turn groups (still never touching protected tail/head)
    if estimate_tokens(out) > budget and keep:
        drop_indices: set[int] = set()
        for g in groups:
            if g in protected_groups:
                continue
            if estimate_tokens([m for idx, m in enumerate(out) if idx not in drop_indices]) <= budget:
                break
            drop_indices.update([g["assistant"], *g["tools"]])
            stats["dropped_turn_groups"] += 1
        if drop_indices:
            out = [m for idx, m in enumerate(out) if idx not in drop_indices]

    stats["tokens_after"] = estimate_tokens(out)
    return out, stats


# ---------------------------------------------------------------------------
# MA2: structured ContextPack for spawn handoffs (fixed schema, bounded size)
# ---------------------------------------------------------------------------

CONTEXT_PACK_BUDGET_BY_ROLE = {
    "lead": 4000,
    "recon": 1600,
    "hunter": 2200,
    "trace": 2000,
    "verifier": 3600,
    "record_verifier": 3600,
    "final_verifier": 3600,
    "critic": 1500,
    "reproducer": 3200,
}
DEFAULT_CONTEXT_PACK_TOKENS = 3000
_MIN_CLAIM_CHARS = 120
_MIN_TITLE_CHARS = 40


def _pack_item(n: dict) -> dict:
    meta = n.get("meta") or {}
    cites = []
    for c in (n.get("citations") or [])[:8]:
        if not isinstance(c, dict):
            continue
        cites.append({
            "file": c.get("file"),
            "line_start": c.get("line_start"),
            "line_end": c.get("line_end"),
            "code": c.get("code") or "",
        })
    return {
        "fact_id": n.get("id") or n.get("fact_id"),
        "type": n.get("fact_type"),
        "title": str(n.get("title") or ""),
        "claim": str(n.get("detail") or ""),
        "severity": meta.get("severity"),
        "cwe": meta.get("cwe"),
        "verdict_summary": str(n.get("verdict_summary") or _verdict_summary(n) or ""),
        "citations": cites,
        "open_question": str(meta.get("open_question") or ""),
    }


def _verdict_summary(n: dict) -> str:
    if n.get("fact_type") == "verdict":
        meta = n.get("meta") or {}
        return f"{meta.get('gate', 'candidate_review')}:{meta.get('decision', '')}"
    return ""


def pack_tokens(pack: list[dict]) -> int:
    return estimate_tokens([{"role": "user", "content": json.dumps(pack, ensure_ascii=False, separators=(",", ":"))}])


def build_context_pack(
    nodes: list[dict], *, role: str = "hunter", token_budget: int | None = None,
) -> tuple[list[dict], dict]:
    """Build a fixed-schema, token-bounded context pack for a spawn handoff.

    Truncation order is strict: ``claim`` (detail) -> citation ``code`` bodies ->
    extra items. ``file`` + ``line_start`` + ``line_end`` locators are NEVER
    dropped or altered, and ``fact_id`` always survives. Returns (pack, stats).
    """
    budget = int(token_budget or CONTEXT_PACK_BUDGET_BY_ROLE.get(role, DEFAULT_CONTEXT_PACK_TOKENS))
    budget = max(300, budget)
    pack = [_pack_item(n) for n in nodes if isinstance(n, dict)]
    stats = {
        "budget": budget, "items_in": len(pack), "items_out": len(pack),
        "claim_truncated": 0, "citation_code_stripped": 0, "dropped_items": 0,
        "tokens": 0, "role": role,
    }
    if not pack:
        stats["tokens"] = 0
        return pack, stats

    # Phase 1: shrink the longest claims first (strictly decreasing each pass).
    for _ in range(64):
        if pack_tokens(pack) <= budget:
            break
        candidates = [it for it in pack if len(it["claim"]) > _MIN_CLAIM_CHARS + 1]
        if not candidates:
            break
        longest = max(candidates, key=lambda it: len(it["claim"]))
        cur_len = len(longest["claim"])
        overflow_chars = max(0, pack_tokens(pack) - budget) * 4
        keep = max(_MIN_CLAIM_CHARS, cur_len - max(80, overflow_chars))
        keep = min(keep, max(_MIN_CLAIM_CHARS, cur_len - 2))
        longest["claim"] = longest["claim"][:keep].rstrip() + "…"
        stats["claim_truncated"] += 1

    # Phase 2: strip citation code bodies (locators stay intact).
    if pack_tokens(pack) > budget:
        items_sorted = sorted(
            (it for it in pack for c in it["citations"] if c.get("code")),
            key=lambda it: -max((len(c.get("code") or "") for c in it["citations"]), default=0),
        )
        for it in items_sorted:
            if pack_tokens(pack) <= budget:
                break
            for c in it["citations"]:
                if c.get("code"):
                    c["code"] = ""
                    c["code_omitted"] = True
                    stats["citation_code_stripped"] += 1
                    if pack_tokens(pack) <= budget:
                        break

    # Phase 3: shorten titles/claims of remaining items.
    if pack_tokens(pack) > budget:
        for it in pack:
            if pack_tokens(pack) <= budget:
                break
            it["title"] = it["title"][:_MIN_TITLE_CHARS]
            it["claim"] = it["claim"][:60]
            it["verdict_summary"] = it["verdict_summary"][:80]
            it["open_question"] = it["open_question"][:80]
            if pack_tokens(pack) > budget:
                for c in it["citations"]:
                    c.pop("code", None)
                    c["code_omitted"] = True

    # Phase 4: drop trailing whole items (keep at least one), but report dropped ids.
    dropped_ids: list[str] = []
    while len(pack) > 1 and pack_tokens(pack) > budget:
        dropped = pack.pop()
        dropped_ids.append(str(dropped.get("fact_id")))
        stats["dropped_items"] += 1
    stats["items_out"] = len(pack)
    stats["tokens"] = pack_tokens(pack)
    stats["within_budget"] = stats["tokens"] <= budget
    if dropped_ids:
        stats["dropped_fact_ids"] = dropped_ids
    return pack, stats
