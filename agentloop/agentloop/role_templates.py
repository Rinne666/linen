"""Render role dispatch prompt templates stored in the skill library.

Templates are method guidance only (same trust level as skills): they are loaded
from the ``role-templates`` skill (project skill root first, or a trusted plugin
skill with that name) and wrapped around the runtime-authored mission.  Missing
or invalid templates fall back to the raw mission so a bad edit can never block
a run or weaken code-enforced gates/tool permissions.
"""
from __future__ import annotations

import re
from typing import Any

ROLE_TEMPLATE_SKILL = "role-templates"
TEMPLATE_PREFIX = "templates"
MAX_RENDERED_CHARS = 6000
ROLE_LABELS = {
    "recon": "侦察", "hunter": "猎查", "trace": "追踪", "verifier": "初核",
    "record_verifier": "终核", "final_verifier": "终验", "critic": "复盘", "reproducer": "复现",
}
ROLE_TEMPLATE_FILES = {
    "recon": "recon.md", "hunter": "hunter.md", "trace": "trace.md",
    "verifier": "verifier.md", "record_verifier": "record_verifier.md",
    "final_verifier": "final_verifier.md",
    "critic": "critic.md", "reproducer": "reproducer.md",
}
TIEBREAK_TEMPLATE_FILE = "verifier-tiebreak.md"
ALLOWED_VARIABLES = frozenset({"role", "goal", "target", "mission", "context", "gate"})
REQUIRED_VARIABLES = frozenset({"mission"})
_ANY_BRACES = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")


def _parse_template(text: str) -> tuple[str, str, str]:
    """Return (frontmatter role, version, body). Forgiving key:value frontmatter."""
    meta: dict[str, str] = {}
    body = text
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end = None
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                end = i
                break
        if end is not None:
            for raw in lines[1:end]:
                line = raw.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                meta[k.strip().lower()] = v.strip().strip("'\"")
            body = "\n".join(lines[end + 1:])
    return meta.get("role", ""), meta.get("version", "1"), body.strip()


def _fallback(mission: str, reason: str) -> dict:
    return {"ok": True, "text": mission, "source": "fallback", "reason": reason}


def render_role_mission(
    skills_runtime: Any,
    *,
    role: str,
    mission: str,
    goal: str = "",
    target: str = "",
    context_ids: list[str] | None = None,
    tiebreak: bool = False,
) -> dict:
    """Render the role prompt template around ``mission``; never raises."""
    raw = str(mission or "")
    try:
        role = str(role or "").strip()
        if role not in ROLE_TEMPLATE_FILES:
            return _fallback(raw, f"unknown role: {role}")
        if skills_runtime is None:
            return _fallback(raw, "skills runtime unavailable")
        fname = TIEBREAK_TEMPLATE_FILE if (tiebreak and role == "verifier") else ROLE_TEMPLATE_FILES[role]
        rel = f"{TEMPLATE_PREFIX}/{fname}"
        res = skills_runtime.read_file(ROLE_TEMPLATE_SKILL, rel)
        if not isinstance(res, dict) or not res.get("ok"):
            return _fallback(raw, "template not found")
        text = str(res.get("content") or "")
        tpl_role, version, body = _parse_template(text)
        if tpl_role and tpl_role != role:
            return _fallback(raw, f"template role mismatch: {tpl_role}")
        if not body:
            return _fallback(raw, "empty template")
        names = [m.group(1) for m in _ANY_BRACES.finditer(body)]
        bad = sorted({n for n in names if n not in ALLOWED_VARIABLES})
        if bad:
            return _fallback(raw, f"unknown template variables: {', '.join(bad)}")
        if not REQUIRED_VARIABLES.issubset(set(names)):
            return _fallback(raw, "template must include {{mission}}")
        ctx = ", ".join(str(x) for x in (context_ids or []) if str(x)) or "（无）"
        if tiebreak:
            gate_label = "独立仲裁"
        elif role == "verifier":
            gate_label = "初核门"
        elif role == "record_verifier":
            gate_label = "终核门"
        elif role == "final_verifier":
            gate_label = "终验门"
        else:
            gate_label = "无"
        values = {
            "role": ROLE_LABELS.get(role, role),
            "goal": str(goal or "")[:2000],
            "target": str(target or ""),
            "mission": raw,
            "context": ctx,
            "gate": gate_label,
        }
        rendered = _ANY_BRACES.sub(lambda m: values.get(m.group(1), m.group(0)), body).strip()
        if "{{" in rendered or "}}" in rendered:
            return _fallback(raw, "unresolved template braces")
        if len(rendered) > MAX_RENDERED_CHARS:
            return _fallback(raw, f"rendered template too long ({len(rendered)} chars)")
        return {
            "ok": True, "text": rendered, "source": f"skill:{ROLE_TEMPLATE_SKILL}",
            "file": rel, "version": version or "1",
        }
    except Exception as exc:  # fail-open to the runtime-authored mission
        return _fallback(raw, f"{type(exc).__name__}: {exc}")
