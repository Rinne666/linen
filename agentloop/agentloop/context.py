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
