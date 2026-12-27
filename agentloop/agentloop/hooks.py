"""HR3: lightweight lifecycle hooks (observe or deny; NEVER escalate permissions).

HookContext is a plain dict-like payload. ``before_tool`` may return a non-empty
reason string to deny the call (converted to error="hook_denied"); returning None
allows. Hooks cannot change tool roles, graph gates, verdicts or runtime_validated.
"""
from __future__ import annotations

from typing import Callable


class HookRegistry:
    def __init__(self):
        self._before_tool: list[Callable[[dict], str | None]] = []
        self._after_tool: list[Callable[[dict, dict], None]] = []
        self._events: list[tuple[str, object]] = []

    def on_before_tool(self, fn: Callable[[dict], str | None]) -> None:
        self._before_tool.append(fn)

    def on_after_tool(self, fn: Callable[[dict, dict], None]) -> None:
        self._after_tool.append(fn)

    def before_tool(self, context: dict) -> str | None:
        for fn in self._before_tool:
            try:
                reason = fn(context)
            except Exception as exc:
                return f"hook_error:{type(exc).__name__}"
            if reason:
                return str(reason)[:300]
        return None

    def after_tool(self, context: dict, result: dict) -> None:
        for fn in self._after_tool:
            try:
                fn(context, result)
            except Exception:
                pass
