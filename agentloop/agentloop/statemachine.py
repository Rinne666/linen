"""LP1: explicit, pure agent-loop state machine.

``advance(state, event) -> state`` is a total function: every (state, event) pair
maps to a defined next state (terminal states are absorbing). The runtime emits
``agent.phase`` events on transitions so loops are replayable and resumable.
"""
from __future__ import annotations

PHASES = (
    "init", "model_call", "tool_exec", "compact", "finish_check",
    "done", "failed", "timeout", "cancelled", "budget_exhausted", "stalled",
)
TERMINAL_PHASES = frozenset({"done", "failed", "timeout", "cancelled", "budget_exhausted", "stalled"})

_TRANSITIONS: dict[str, dict[str, str]] = {
    "init": {
        "start": "model_call", "cancel": "cancelled", "timeout": "timeout",
    },
    "model_call": {
        "compact": "compact", "model_ok": "tool_exec", "finish": "finish_check",
        "error": "failed", "cancel": "cancelled", "timeout": "timeout",
        "budget": "budget_exhausted", "stall": "stalled",
    },
    "compact": {
        "resume": "model_call", "cancel": "cancelled", "timeout": "timeout",
    },
    "tool_exec": {
        "tool_ok": "model_call", "finish_accepted": "done", "finish_refused": "finish_check",
        "subagent_done": "done", "cancel": "cancelled", "timeout": "timeout",
        "budget": "budget_exhausted", "stall": "stalled", "error": "failed",
    },
    "finish_check": {
        "accepted": "done", "refused": "model_call", "subagent_done": "done",
        "cancel": "cancelled", "timeout": "timeout", "error": "failed",
    },
    # Terminal states absorb every event.
    "done": {}, "failed": {}, "timeout": {}, "cancelled": {},
    "budget_exhausted": {}, "stalled": {},
}

# Explicit event list used by tests to assert the table covers every branch.
EVENTS = (
    "start", "compact", "resume", "model_ok", "finish", "tool_ok",
    "finish_accepted", "finish_refused", "accepted", "refused",
    "subagent_done", "error", "cancel", "timeout", "budget", "stall",
)


def advance(state: str, event: str) -> str:
    """Pure transition function; unknown events leave the state unchanged."""
    if state not in _TRANSITIONS:
        raise ValueError(f"unknown agent phase: {state!r}")
    if state in TERMINAL_PHASES:
        return state
    nxt = _TRANSITIONS[state].get(event)
    return nxt if nxt is not None else state
