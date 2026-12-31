"""HR1: pure policy helpers extracted from runtime (no IO, no globals)."""
from __future__ import annotations

DEFAULT_ROLE_TOKEN_QUOTA = {
    "lead": 0.10, "recon": 0.05, "hunter": 0.35, "trace": 0.05,
    "verifier": 0.10, "record_verifier": 0.10, "final_verifier": 0.05,
    "critic": 0.10, "reproducer": 0.05,
}


def effective_review_reserve(cfg) -> int:
    try:
        configured = max(0, int(getattr(cfg, "review_reserve_agents", 0) or 0))
    except (TypeError, ValueError):
        configured = 0
    return min(configured, max(0, int(getattr(cfg, "max_agents", 0) or 0)) // 4)


def effective_reproducer_reserve(cfg) -> int:
    reserve = effective_review_reserve(cfg)
    try:
        configured = max(0, int(getattr(cfg, "reproducer_reserve_agents", 0) or 0))
    except (TypeError, ValueError):
        configured = 0
    if reserve < 2:
        return 0
    return min(configured, max(1, reserve // 2))


def role_quota_fraction(cfg, role: str) -> float:
    configured = getattr(cfg, "role_token_quota", None) or {}
    try:
        raw = configured.get(role)
        if raw is None:
            raw = DEFAULT_ROLE_TOKEN_QUOTA.get(role, 0.0)
        return max(0.0, min(1.0, float(raw)))
    except (TypeError, ValueError, AttributeError):
        return 0.0


def role_token_limit(cfg, role: str) -> int:
    total = int(getattr(cfg, "max_tokens_total", 0) or 0)
    if total <= 0:
        return 0
    return int(total * role_quota_fraction(cfg, role))


def effective_finalize_grace(cfg) -> float:
    timeout = float(getattr(cfg, "timeout_seconds", 0) or 0)
    if timeout <= 0:
        return 0.0
    try:
        configured = float(getattr(cfg, "finalize_grace_seconds", 0) or 0)
    except (TypeError, ValueError):
        configured = 0.0
    grace = configured if configured > 0 else max(30.0, 0.10 * timeout)
    return min(grace, timeout * 0.25)


def max_steps_for_role(cfg, role: str, is_root: bool) -> int:
    default_steps = (cfg.max_steps_lead if is_root else
                     (min(cfg.max_steps_subagent, cfg.max_steps_critic) if role == "critic" else cfg.max_steps_subagent))
    try:
        override = int((getattr(cfg, "max_steps_by_role", None) or {}).get(role) or 0)
    except (TypeError, ValueError):
        override = 0
    return override if override > 0 else default_steps
