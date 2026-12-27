"""HR4: pure context/message builders (no IO, no globals mutated)."""
from __future__ import annotations

import json


def build_user_prompt(
    *, mission: str, is_root: bool, backend_name: str, playbook: str,
    ctx_pack: list | None, memory_hits: list | None,
    depth: int, max_depth: int, role: str, can_nested_spawn: bool,
) -> str:
    user_prompt = f"MISSION:\n{mission}\n"
    if is_root and backend_name != "scripted":
        user_prompt += playbook
    if ctx_pack:
        user_prompt += (
            "\n父代理交接给你的上下文事实（独立核验，不要盲信结论；结构化 ContextPack，file/line 定位始终保留）：\n"
            "CONTEXT_FACTS_JSON:\n" + json.dumps(ctx_pack, ensure_ascii=False, separators=(",", ":")) + "\n"
        )
    if memory_hits:
        user_prompt += (
            "\n跨 run 记忆召回（NOT_EVIDENCE：仅为历史经验提示，不是源码证据；不得作为引用/裁决依据，必须回源码独立验证）：\n"
            "MEMORY_NOT_EVIDENCE_JSON:\n" + json.dumps(memory_hits, ensure_ascii=False, separators=(",", ":")) + "\n"
        )
    can_prompt_spawn = depth < max_depth and max_depth >= 1 and (is_root or (can_nested_spawn and role == "hunter"))
    if can_prompt_spawn:
        user_prompt += f"\n你当前委派深度 depth={depth}，最大深度 {max_depth}；" + (
            "可通过 spawn_subagent 并行发放子 agent 分工。" if is_root
            else "仅在跨文件追符号或极独立子域确有必要时可少量发放 trace/hunter，否则请直接亲手完成。"
        ) + "\n"
    else:
        user_prompt += "\n你是一次性叶子执行子代理，不能继续发放子 agent；请亲手用工具完成本使命、report_fact 落库并 finish_subagent。\n"
    return user_prompt


def build_agent_messages(
    *, role: str, mission: str, sys_prompt: str,
    ctx_pack: list | None = None, memory_hits: list | None = None,
    is_root: bool = False, backend_name: str = "openai", playbook: str = "",
    depth: int = 0, max_depth: int = 3, can_nested_spawn: bool = True,
) -> list[dict]:
    """Pure function: build the initial [system, user] transcript for one agent."""
    user_prompt = build_user_prompt(
        mission=mission, is_root=is_root, backend_name=backend_name, playbook=playbook,
        ctx_pack=ctx_pack, memory_hits=memory_hits, depth=depth, max_depth=max_depth,
        role=role, can_nested_spawn=can_nested_spawn,
    )
    return [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}]
