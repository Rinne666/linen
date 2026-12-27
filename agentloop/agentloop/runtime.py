"""HR1 compatibility facade: the AgentLoopRunner lives in ``agentloop.harness.loop``.

Public names re-exported unchanged so existing imports keep working.
"""
from __future__ import annotations

import time  # re-exported for tests patching agentloop.runtime.time.sleep

from .capabilities import apply_tool_overrides
from .gates import candidate_review_pair, evaluate_candidate, obligations_brief, review_obligations
from .harness.loop import (
    CODE_EXTS, DEFAULT_ROLE_TOKEN_QUOTA, HARNESS_VERSION, LEAD_PLAYBOOK, PARALLEL_READ_ONLY_TOOLS,
    ROLE_DESCRIPTIONS, SPAWNABLE_ROLES, SYSTEM_BASE, TIEBREAK_MARKER, AgentLoopRunner, RunConfig,
    TokenLedger, build_tool_schemas, harness_fingerprint,
)

__all__ = [
    "AgentLoopRunner", "RunConfig", "TokenLedger", "apply_tool_overrides",
    "build_tool_schemas", "harness_fingerprint", "evaluate_candidate",
    "candidate_review_pair", "obligations_brief", "review_obligations",
    "CODE_EXTS", "ROLE_DESCRIPTIONS", "SPAWNABLE_ROLES", "SYSTEM_BASE",
    "LEAD_PLAYBOOK", "HARNESS_VERSION", "DEFAULT_ROLE_TOKEN_QUOTA",
    "PARALLEL_READ_ONLY_TOOLS", "TIEBREAK_MARKER",
]
