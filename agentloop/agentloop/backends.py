"""Model backends for agentloop: OpenAI-compatible, Anthropic, and offline Scripted.

All backends return a normalized reply dict:
{
  "content": str,
  "tool_calls": [{"id": str, "name": str, "arguments": dict}],
  "usage": {"prompt": int, "completion": int, "total": int},
  "finish_reason": str,
}
Messages passed in use OpenAI chat format; AnthropicBackend converts internally.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_OPENAI_MODEL = "kimi/k3.2-flash"
DEFAULT_OPENAI_BASE_URL = "http://127.0.0.1:3425/v1"
DEFAULT_LOCAL_GATEWAY_API_KEY = "magpie"


class BackendError(RuntimeError):
    def __init__(self, message: str, kind: str = "transport", status: int | None = None, retry_after: float | None = None):
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.retry_after = retry_after


def _retry_delay(attempt: int, retry_after: float | None = None) -> float:
    """LP7: honor Retry-After on rate limits; otherwise full-jitter 1.5^n capped at 8s."""
    if retry_after is not None and retry_after > 0:
        return min(30.0, float(retry_after))
    import random
    return min(8.0, random.uniform(0.0, 1.5 ** max(0, int(attempt))))


def _parse_retry_after(headers) -> float | None:
    if not headers:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if val > 0 else None


def _parse_args(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            v = json.loads(raw)
            return v if isinstance(v, dict) else {"value": v}
        except json.JSONDecodeError:
            return {"__invalid_json__": raw[:500]}
    return {}


def _estimate_tokens(messages: list[dict]) -> int:
    chars = 0
    for m in messages:
        c = m.get("content")
        chars += len(c) if isinstance(c, str) else len(json.dumps(c, ensure_ascii=False, default=str))
        for tc in m.get("tool_calls") or []:
            chars += len(json.dumps(tc, ensure_ascii=False, default=str))
    return max(1, chars // 4)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx instead of following it.

    Python's default urllib opener follows redirects and re-sends request headers
    (including Authorization / x-api-key) to the new location, which turns a
    redirecting or compromised gateway into a credential exfiltration path.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _http_json(url: str, headers: dict, body: dict, timeout: float) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers}, method="POST",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=max(1.0, timeout)) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        if 300 <= exc.code < 400:
            # Never follow redirects with credentials attached.
            raise BackendError(
                f"HTTP {exc.code} redirect rejected (redirects are not followed; credentials are never forwarded)",
                kind="redirect", status=exc.code,
            ) from exc
        kind = "rate_limited" if exc.code == 429 else ("auth" if exc.code in (401, 403) else ("server" if exc.code >= 500 else "client"))
        retry_after = _parse_retry_after(getattr(exc, "headers", None)) if exc.code in (429, 503) else None
        raise BackendError(f"HTTP {exc.code}: {detail}", kind=kind, status=exc.code, retry_after=retry_after) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise BackendError(f"transport error: {type(exc).__name__}: {exc}", kind="transport") from exc
    except json.JSONDecodeError as exc:
        raise BackendError(f"invalid JSON response: {exc}", kind="decode") from exc


class OpenAIBackend:
    name = "openai"

    def __init__(self, base_url: str | None = None, api_key: str | None = None, model: str | None = None, max_retries: int = 2):
        merged_env = os.environ
        env_base = (merged_env.get("OPENAI_BASE_URL") or merged_env.get("HARNESS_BASE_URL") or DEFAULT_OPENAI_BASE_URL).rstrip("/")
        self.base_url = (base_url or env_base).rstrip("/")
        explicit_base = base_url is not None and bool(str(base_url).strip())

        def _origin(u: str) -> tuple[str, int | None]:
            p = urllib.parse.urlparse(u)
            return (p.hostname or "").lower(), p.port

        # Never attach env credentials to a caller-supplied base_url whose origin differs
        # from the configured endpoint origin (prevents API-key exfiltration via base_url).
        may_use_env_key = (not explicit_base) or (_origin(self.base_url) == _origin(env_base))
        env_key = (merged_env.get("OPENAI_API_KEY") or merged_env.get("HARNESS_API_KEY") or "").strip() if may_use_env_key else ""
        key = (api_key or env_key or "").strip()
        if not key and urllib.parse.urlparse(self.base_url).hostname in ("127.0.0.1", "localhost", "::1"):
            key = DEFAULT_LOCAL_GATEWAY_API_KEY
        self.api_key = key
        self.model = model or merged_env.get("OPENAI_MODEL") or merged_env.get("HARNESS_MODEL") or DEFAULT_OPENAI_MODEL
        self.max_retries = max_retries

    def chat(self, messages: list[dict], tools: list[dict], timeout: float, max_tokens: int = 8192, allow_tools: bool = True) -> dict:
        body: dict = {
            "model": self.model, "messages": messages, "temperature": 0.0, "max_tokens": max_tokens,
        }
        if tools and allow_tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
            body["tool_choice"] = "auto"
        headers = {"Authorization": f"Bearer {self.api_key}"}
        last_err: Exception | None = None
        call_deadline = time.monotonic() + max(0.0, timeout)
        for attempt in range(self.max_retries + 1):
            rem = call_deadline - time.monotonic()
            if rem <= 0.3:
                raise BackendError("API call deadline exceeded (including retries)", kind="timeout")
            t0 = time.monotonic()
            try:
                data = _http_json(f"{self.base_url}/chat/completions", headers, body, rem)
                choice = (data.get("choices") or [{}])[0]
                msg = choice.get("message") or {}
                calls = []
                for idx, tc in enumerate(msg.get("tool_calls") or []):
                    fn = tc.get("function") or {}
                    calls.append({
                        "id": str(tc.get("id") or f"call_{idx}_{int(t0*1000)}"),
                        "name": str(fn.get("name") or ""),
                        "arguments": _parse_args(fn.get("arguments")),
                    })
                u = data.get("usage") or {}
                p = int(u.get("prompt_tokens") or 0)
                c = int(u.get("completion_tokens") or 0)
                details = u.get("prompt_tokens_details") or {}
                cached = int(details.get("cached_tokens") or u.get("cached_tokens") or 0)
                return {
                    "content": msg.get("content") or "",
                    "tool_calls": calls,
                    "usage": {
                        "prompt": p, "completion": c, "cached": cached,
                        "total": int(u.get("total_tokens") or (p + c)),
                    },
                    "finish_reason": choice.get("finish_reason") or "stop",
                }
            except BackendError as exc:
                last_err = exc
                if exc.kind in ("auth", "client", "decode", "redirect") or attempt >= self.max_retries:
                    raise
            except Exception as exc:
                last_err = exc
                if attempt >= self.max_retries:
                    raise BackendError(str(exc), kind="transport") from exc
            rem_after = call_deadline - time.monotonic()
            if rem_after <= 0.6:
                raise BackendError("API call deadline exceeded during retry backoff", kind="timeout")
            ra = getattr(last_err, "retry_after", None) if isinstance(last_err, BackendError) else None
            time.sleep(min(_retry_delay(attempt, ra), rem_after - 0.3))
        raise BackendError(str(last_err or "request failed"), kind="transport")


class AnthropicBackend:
    name = "anthropic"

    def __init__(self, base_url: str | None = None, api_key: str | None = None, model: str | None = None, max_retries: int = 2):
        self.base_url = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com/v1").rstrip("/")
        self.api_key = (api_key or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("HARNESS_API_KEY") or "").strip()
        self.model = model or os.environ.get("ANTHROPIC_MODEL") or "claude-sonnet-4-20250514"
        self.max_retries = max_retries

    def _convert_messages(self, messages: list[dict]) -> tuple[str, list[dict]]:
        system_parts: list[str] = []
        out: list[dict] = []
        for m in messages:
            role = m.get("role")
            if role == "system":
                system_parts.append(str(m.get("content") or ""))
            elif role == "user":
                out.append({"role": "user", "content": [{"type": "text", "text": str(m.get("content") or "")}]})
            elif role == "assistant":
                blocks: list[dict] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": str(m["content"])})
                for tc in m.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    blocks.append({
                        "type": "tool_use", "id": tc.get("id"),
                        "name": fn.get("name"), "input": _parse_args(fn.get("arguments")),
                    })
                out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
            elif role == "tool":
                block = {
                    "type": "tool_result", "tool_use_id": m.get("tool_call_id"),
                    "content": str(m.get("content") or ""),
                }
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) and out[-1]["content"][0].get("type") == "tool_result":
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return "\n\n".join(system_parts), out

    def chat(self, messages: list[dict], tools: list[dict], timeout: float, max_tokens: int = 8192, allow_tools: bool = True) -> dict:
        system, converted = self._convert_messages(messages)
        body: dict = {"model": self.model, "max_tokens": max_tokens, "messages": converted, "temperature": 0.0}
        if system:
            body["system"] = system
        if tools and allow_tools:
            body["tools"] = [{"name": t["name"], "description": t.get("description", ""), "input_schema": t["parameters"]} for t in tools]
            body["tool_choice"] = {"type": "auto"}
        else:
            body["tool_choice"] = {"type": "none"}
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        last_err: Exception | None = None
        call_deadline = time.monotonic() + max(0.0, timeout)
        for attempt in range(self.max_retries + 1):
            rem = call_deadline - time.monotonic()
            if rem <= 0.3:
                raise BackendError("API call deadline exceeded (including retries)", kind="timeout")
            try:
                data = _http_json(f"{self.base_url}/messages", headers, body, rem)
                blocks = data.get("content") or []
                texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
                calls = [
                    {"id": str(b.get("id")), "name": str(b.get("name")), "arguments": b.get("input") or {}}
                    for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"
                ]
                u = data.get("usage") or {}
                p = int(u.get("input_tokens") or 0)
                c = int(u.get("output_tokens") or 0)
                cached = int(u.get("cache_read_input_tokens") or 0)
                return {
                    "content": "\n".join(t for t in texts if t), "tool_calls": calls,
                    "usage": {"prompt": p, "completion": c, "cached": cached, "total": p + c},
                    "finish_reason": data.get("stop_reason") or "end_turn",
                }
            except BackendError as exc:
                last_err = exc
                if exc.kind in ("auth", "client", "decode", "redirect") or attempt >= self.max_retries:
                    raise
            rem_after = call_deadline - time.monotonic()
            if rem_after <= 0.6:
                raise BackendError("API call deadline exceeded during retry backoff", kind="timeout")
            ra = getattr(last_err, "retry_after", None) if isinstance(last_err, BackendError) else None
            time.sleep(min(_retry_delay(attempt, ra), rem_after - 0.3))
        raise BackendError("anthropic retries exhausted", kind="transport")


# --------------------------------------------------------------------------
# Deterministic offline ScriptedBackend.
# Behaves like an LLM issuing tool calls step by step, driven ONLY by the
# conversation messages and real tool results (stateless -> thread-safe).
# --------------------------------------------------------------------------


def _tool_call(call_id: str, name: str, arguments: dict) -> dict:
    return {"id": call_id, "name": name, "arguments": arguments}


def _reply(role_step: int, content: str, calls: list[dict] | None = None, messages: list[dict] | None = None) -> dict:
    calls = calls or []
    prompt_t = _estimate_tokens(messages or [])
    comp_t = _estimate_tokens([{"role": "assistant", "content": content, "tool_calls": calls}])
    return {
        "content": content,
        "tool_calls": calls,
        "usage": {"prompt": prompt_t, "completion": comp_t, "total": prompt_t + comp_t},
        "finish_reason": "tool_calls" if calls else "stop",
    }


def _history(messages: list[dict]) -> list[dict]:
    """Reconstruct ordered tool invocations with their parsed results."""
    calls_by_id: dict[str, dict] = {}
    out: list[dict] = []
    for m in messages:
        from .harness import EnvelopeError, unwrap_untrusted_output
        if m.get("role") == "assistant":
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                calls_by_id[tc.get("id")] = {"name": fn.get("name"), "arguments": _parse_args(fn.get("arguments"))}
        elif m.get("role") == "tool":
            tcid = m.get("tool_call_id")
            meta = calls_by_id.get(tcid, {"name": m.get("name") or "tool", "arguments": {}})
            raw_content = m.get("content")
            if isinstance(raw_content, str) and raw_content.startswith("<<AGENTLOOP_UNTRUSTED_DATA"):
                try:
                    raw_content = unwrap_untrusted_output(raw_content)
                except EnvelopeError:
                    pass
            try:
                parsed = json.loads(raw_content) if isinstance(raw_content, str) else raw_content
            except json.JSONDecodeError:
                parsed = {"raw": raw_content}
            out.append({"id": tcid, "name": meta["name"], "arguments": meta.get("arguments") or {}, "result": parsed})
    return out


def _user_prompt(messages: list[dict]) -> str:
    for m in messages:
        if m.get("role") == "user":
            return str(m.get("content") or "")
    return ""


def _context_facts_from_prompt(prompt: str) -> list[dict]:
    marker = "CONTEXT_FACTS_JSON:"
    if marker not in prompt:
        return []
    tail = prompt.split(marker, 1)[1]
    # JSON array runs until the closing "\n" line delimiter appended by runtime.
    start = tail.find("[")
    if start < 0:
        return []
    decoder = json.JSONDecoder()
    try:
        val, _ = decoder.raw_decode(tail[start:])
    except json.JSONDecodeError:
        return []
    if not isinstance(val, list):
        return []
    # Normalize ContextPack schema ({"type": ...}) to the internal fact view.
    out = []
    for item in val:
        if not isinstance(item, dict):
            continue
        if "fact_type" not in item and "type" in item:
            item = {**item, "fact_type": item.get("type")}
        if "id" not in item and "fact_id" in item:
            item = {**item, "id": item.get("fact_id")}
        out.append(item)
    return out


def _cite_from_lines(file: str, rows: list[dict], idx_start: int, span: int = 3) -> dict:
    chunk = rows[max(0, idx_start):max(0, idx_start) + span]
    if not chunk:
        chunk = rows[:1]
    return {
        "file": file,
        "line_start": chunk[0]["no"],
        "line_end": chunk[-1]["no"],
        "code": "\n".join(r["code"] for r in chunk),
    }


class ScriptedBackend:
    """Offline multi-agent scenario engine driving the real agent loop via tool calls."""

    name = "scripted"

    def __init__(self, model: str = "offline-scripted-v1", step_delay_ms: int = 0, inject_citation_error: bool = True):
        self.model = model
        self.step_delay_ms = max(0, int(step_delay_ms))
        self.inject_citation_error = inject_citation_error

    def chat(self, messages: list[dict], tools: list[dict], timeout: float, max_tokens: int = 4096, allow_tools: bool = True) -> dict:
        if self.step_delay_ms:
            time.sleep(self.step_delay_ms / 1000.0)
        sys_msg = next((str(m.get("content") or "") for m in messages if m.get("role") == "system"), "")
        role_m = re.search(r"ROLE:\s*([a-z_]+)", sys_msg)
        role = role_m.group(1) if role_m else "hunter"
        available = {t["name"] for t in tools} if allow_tools else set()

        if role == "lead":
            return self._lead(messages, available)
        if role == "recon":
            return self._recon(messages, available)
        if role in ("hunter", "trace"):
            return self._hunter_or_trace(role, messages, available)
        if role == "verifier":
            return self._verifier(messages, available)
        if role == "record_verifier":
            return self._record_verifier(messages, available)
        if role == "critic":
            return self._critic(messages, available)
        if role == "reproducer":
            return self._reproducer(messages, available)
        return self._hunter_or_trace("hunter", messages, available)

    # ------------------------------------------------------------- lead loop

    def _lead(self, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)

        def tc(call_name: str, args: dict):
            return _reply(len(hist), f"执行编排步骤：{call_name}", [_tool_call(f"lead_{len(hist)}", call_name, args)], messages)

        def spawn_indices(marker: str) -> list[int]:
            out = []
            for idx, h in enumerate(hist):
                if h["name"] not in ("spawn_subagent", "spawn_subagents"):
                    continue
                if h["name"] == "spawn_subagent":
                    ms = [str(h["arguments"].get("mission", "")), str(h["arguments"].get("role", ""))]
                else:
                    ms = [str(t.get("mission", "")) for t in (h["arguments"].get("tasks") or [])]
                if any(marker in m for m in ms):
                    out.append(idx)
            return out

        def all_spawns_done() -> bool:
            # hist only contains tool messages after they finished executing.
            return True

        def last_action_index() -> int:
            return len(hist) - 1

        # Stage 1: Recon
        recon_idx = (spawn_indices("ROLE_STAGE:recon") or [None])[-1]
        if recon_idx is None:
            return tc("spawn_subagent", {
                "role": "recon",
                "mission": "ROLE_STAGE:recon 梳理代码库结构、外部输入入口、高权限 sink 与防护文件；精读核心源码文件。",
            })

        # Stage 2: Parallel initial hunters
        ih_indices = spawn_indices("ROLE_STAGE:initial-hunt")
        if not ih_indices:
            return tc("spawn_subagents", {
                "tasks": [
                    {"role": "hunter", "mission": "ROLE_STAGE:initial-hunt 审计 SQL 注入风险：检查 execute_raw / execute_query / 字符串拼接 SQL 的调用点与跨文件 sink 实现。"},
                    {"role": "hunter", "mission": "ROLE_STAGE:initial-hunt 审计命令注入风险：检查 subprocess / shell=True / os.system 拼接外部输入的调用点。"},
                    {"role": "hunter", "mission": "ROLE_STAGE:initial-hunt 审计路径穿越风险：检查 open( / os.path.join 使用外部文件名且缺少 .. 与规范化校验的路径。"},
                ]
            })
        cursor = max(ih_indices)

        # Stages 3 & 4: deterministic graph-obligation review waves via spawn_reviewers
        def review_stage_done(gate: str, obligation_key: str, anchor: int):
            calls = [
                idx for idx, h in enumerate(hist)
                if idx > anchor and h["name"] == "spawn_reviewers" and h["arguments"].get("gate") == gate
            ]
            if not calls:
                return False, tc("spawn_reviewers", {"gate": gate, "max_tasks": 8, "candidates_per_task": 1}), anchor
            last_call = calls[-1]
            res = hist[last_call]["result"] or {}
            brief = res.get("open_review_obligations") or {}
            remaining = int(brief.get(obligation_key) or 0)
            if remaining > 0 and len(calls) < 4 and res.get("ok") and not res.get("error"):
                return False, tc("spawn_reviewers", {"gate": gate, "max_tasks": 8, "candidates_per_task": 1}), anchor
            return True, None, max(anchor, last_call)

        done3, action3, cursor = review_stage_done("candidate_review", "unverified_count", cursor)
        if not done3:
            return action3
        done4, action4, cursor = review_stage_done("record_review", "pending_record_count", cursor)
        if not done4:
            return action4

        # Stage 5: Critic coverage review
        critic_idx_list = spawn_indices("ROLE_STAGE:critic")
        if not critic_idx_list:
            return tc("spawn_subagent", {
                "role": "critic",
                "mission": "ROLE_STAGE:critic 覆盖复盘：核对真实工具读取记录与仓库文件清单，找出未精读文件与残余覆盖缺口。",
            })
        critic_idx = critic_idx_list[-1]

        # Stage 6: Followup hunter from critic gap suggestions
        fu_indices = spawn_indices("ROLE_STAGE:followup")
        if not fu_indices:
            cres = hist[critic_idx]["result"] or {}
            followups = cres.get("suggested_followups") or []
            if followups:
                return tc("spawn_subagent", {
                    "role": "hunter",
                    "mission": "ROLE_STAGE:followup " + str(followups[0])[:400],
                    "context_fact_ids": (cres.get("fact_ids") or [])[:3],
                })
            cursor = critic_idx
        else:
            cursor = max(fu_indices + [critic_idx])

        # Stage 7: Convergence closure loop until finish policy accepts
        refusals = [idx for idx, h in enumerate(hist) if h["name"] == "finish"]
        last_refusal_idx = refusals[-1] if refusals and not (hist[refusals[-1]]["result"] or {}).get("accepted", True) else None
        base_idx = last_refusal_idx if last_refusal_idx is not None else cursor

        closure_calls = [
            idx for idx, h in enumerate(hist)
            if idx > base_idx and h["name"] == "spawn_reviewers" and h["arguments"].get("gate") == "auto"
        ]
        if closure_calls:
            last_c = closure_calls[-1]
            brief = ((hist[last_c]["result"] or {}).get("open_review_obligations") or {})
            still_open = int(brief.get("unverified_count") or 0) + int(brief.get("pending_record_count") or 0)
            if still_open > 0 and len(closure_calls) < 4 and (hist[last_c]["result"] or {}).get("ok"):
                return tc("spawn_reviewers", {"gate": "auto", "max_tasks": 8, "candidates_per_task": 1})
        else:
            return tc("spawn_reviewers", {"gate": "auto", "max_tasks": 8, "candidates_per_task": 1})

        refused_count = sum(1 for h in hist if h["name"] == "finish" and not (h["result"] or {}).get("accepted", True))
        summary = (
            "已完成 快照 → 侦察 → 并行猎查(含跨文件追踪子代理) → 候选复核门 → 独立记录复核门 → 覆盖复盘 → 缺口补查与双门复核 闭环。"
            "confirmed 仅由通过双门的 finding_verified 记录驱动；rejected 与 needs_validation 均保留独立裁决与理由。"
        )
        return tc("finish", {"summary": summary, "residual_risk": refused_count >= 2})

    # -------------------------------------------------------------- subagents

    def _recon(self, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)
        lists = [h for h in hist if h["name"] == "list_files"]
        reads = [h for h in hist if h["name"] == "read_code_slice"]
        reports = [h for h in hist if h["name"] == "report_fact"]

        if not lists:
            return _reply(len(hist), "先列出冻结快照文件清单。", [_tool_call("r_list", "list_files", {"pattern": "*"})], messages)
        files = (lists[-1]["result"] or {}).get("files") or []
        code_files = [f for f in files if f.endswith(".py")]
        # Deliberately leave admin_tools.py unread so critic has a real gap to find.
        priority = [f for f in ("app.py", "db.py", "auth.py") if f in code_files] + [
            f for f in code_files if f not in ("app.py", "db.py", "auth.py", "admin_tools.py")
        ]
        target_reads = priority[:3] or code_files[:3]

        if len(reads) < len(target_reads) and target_reads:
            batch = []
            already = {r["arguments"].get("file") for r in reads}
            for f in target_reads:
                if f not in already:
                    batch.append(_tool_call(f"r_read_{f}", "read_code_slice", {"file": f, "start_line": 1, "end_line": 120}))
            if batch:
                return _reply(len(hist), "精读核心源码切片。", batch, messages)

        if not reports:
            citations = []
            evidence_lines = []
            for r in reads:
                res = r["result"] or {}
                if res.get("ok") and res.get("lines"):
                    citations.append(_cite_from_lines(res["file"], res["lines"], 0, min(4, len(res["lines"]))))
            return _reply(len(hist), "记录带逐行引用的架构观察。", [_tool_call("r_fact", "report_fact", {
                "fact_type": "observation",
                "title": f"架构侦察：{len(files)} 个快照文件，核心入口位于 {', '.join(target_reads[:3])}",
                "detail": "已精读核心 handler 与数据库 helper；外部输入参数流入 SQL 执行、子进程调用与文件读取路径，具体可利用性交由 hunter 与独立 verifier 判定。",
                "citations": citations,
            })], messages)

        ok_reports = [r for r in reports if (r["result"] or {}).get("ok")]
        fact_ids = [r["result"]["fact_id"] for r in ok_reports if r["result"].get("fact_id")]
        return _reply(len(hist), "侦察完成，提交结构化交接。", [_tool_call("r_fin", "finish_subagent", {
            "summary": f"侦察覆盖 {', '.join(target_reads)}；识别出 SQL 执行、子进程 shell 调用、导出文件路径拼接三类重点面，建议并行 hunter 分线排查。",
            "fact_ids": fact_ids,
            "suggested_followups": [
                "排查 SQL 拼接与 raw query 入口",
                "排查 subprocess shell 调用",
                "排查文件路径拼接 open()",
            ],
        })], messages)

    def _hunter_or_trace(self, role: str, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)
        prompt = _user_prompt(messages)
        greps = [h for h in hist if h["name"] == "grep_source"]
        reads = [h for h in hist if h["name"] == "read_code_slice"]
        reports = [h for h in hist if h["name"] == "report_fact"]
        spawns = [h for h in hist if h["name"] == "spawn_subagent"]
        fins = [h for h in hist if h["name"] == "finish_subagent"]
        if fins:
            return _reply(len(hist), "已提交最终摘要。", None, messages)

        is_trace = role == "trace" or "trace_symbol:" in prompt
        is_followup = "followup" in prompt.lower() or "缺口" in prompt or "admin_tools" in prompt

        if is_trace:
            pattern = r"def execute_raw|def execute_query"
            sym_m = re.search(r"trace_symbol:([A-Za-z_][A-Za-z0-9_]*)", prompt)
            if sym_m:
                pattern = rf"def {sym_m.group(1)}\b"
        elif is_followup:
            pattern = r"pickle\.loads|yaml\.load|\beval\(|\bexec\(|os\.system"
        elif "SQL" in prompt or "sql" in prompt.lower():
            pattern = r"execute_raw|execute_query|sql\s*="
        elif "命令" in prompt or "subprocess" in prompt:
            pattern = r"subprocess\.|shell=True|os\.system"
        elif "路径" in prompt or "open(" in prompt:
            pattern = r"open\(|os\.path\.join"
        else:
            pattern = r"execute_raw|subprocess\.|pickle\.loads|os\.path\.join"

        if not greps:
            return _reply(len(hist), "先用正则搜索定位候选 sink。", [_tool_call("h_grep", "grep_source", {"pattern": pattern, "file_glob": "*.py", "max_results": 20})], messages)

        # Collect candidate read targets from grep hits.
        hits: list[dict] = []
        for g in greps:
            for h in (g["result"] or {}).get("hits") or []:
                if h not in hits:
                    hits.append(h)
        hit_files: list[str] = []
        for h in hits:
            if h["file"] not in hit_files:
                hit_files.append(h["file"])

        already_read = {r["arguments"].get("file") for r in reads}
        want_files = hit_files[:3]
        missing_reads = [f for f in want_files if f not in already_read]
        if missing_reads:
            calls = []
            for f in missing_reads[:2]:
                related = [h["line"] for h in hits if h["file"] == f]
                center = min(related) if related else 1
                calls.append(_tool_call(f"h_read_{f}_{center}", "read_code_slice", {
                    "file": f, "start_line": max(1, center - 10), "end_line": center + 14,
                }))
            return _reply(len(hist), "读取命中点上下文代码行。", calls, messages)

        # SQL hunter: after reading app.py, spawn a depth+1 trace subagent for db.py sink helper.
        if (
            role == "hunter" and ("SQL" in prompt or "sql" in prompt.lower())
            and "trace_symbol:" not in prompt and not spawns and available and "spawn_subagent" in available
        ):
            return _reply(len(hist), "派发一个 trace 子代理独立定位跨文件 SQL 汇点实现。", [
                _tool_call("h_spawn_trace", "spawn_subagent", {
                    "role": "trace",
                    "mission": "trace_symbol:execute_raw 追踪 SQL 汇点函数 execute_raw 与 execute_query 的实现，确认是否做参数化。",
                })
            ], messages)

        # Decide candidate locations from real read results.
        findings = self._extract_hunter_candidates(prompt, reads, is_trace, is_followup)
        already_titles = [
            r["arguments"].get("title") for r in reports
            if (r["result"] or {}).get("ok")
        ]

        # Intentional first-attempt citation error for demo self-healing visibility.
        should_inject_error = (
            self.inject_citation_error and role == "hunter" and not is_trace and not is_followup
            and ("SQL" in prompt or "sql" in prompt.lower())
            and not any((r["result"] or {}).get("ok") is False for r in reports)
            and bool(findings)
        )

        next_idx = len(already_titles)
        if next_idx < len(findings):
            f = dict(findings[next_idx])
            f["citations"] = [dict(c) for c in f["citations"]]
            if should_inject_error:
                f["citations"][0]["code"] = "# 伪造的代码片段（用于演示引用门禁拦截）"
            return _reply(len(hist), f"提交候选发现：{f['title'][:40]}", [_tool_call(f"h_rep_{next_idx}", "report_fact", f)], messages)

        # Build summary from accepted facts.
        ok_reports = [r for r in reports if (r["result"] or {}).get("ok")]
        fact_ids = [r["result"]["fact_id"] for r in ok_reports if r["result"].get("fact_id")]
        summary = (
            f"{role} 完成使命：记录 {len(fact_ids)} 条通过引用校验的事实。"
            if fact_ids else f"{role} 完成使命：在本分工范围内未发现带充分引用的候选。"
        )
        return _reply(len(hist), "整理交接摘要。", [_tool_call("h_fin", "finish_subagent", {
            "summary": summary, "fact_ids": fact_ids,
        })], messages)

    @staticmethod
    def _extract_hunter_candidates(prompt: str, reads: list[dict], is_trace: bool, is_followup: bool) -> list[dict]:
        out: list[dict] = []
        if is_trace:
            for r in reads:
                res = r["result"] or {}
                if not res.get("ok"):
                    continue
                rows = res["lines"]
                for idx, row in enumerate(rows):
                    if "def execute_raw" in row["code"] or "def execute_query" in row["code"]:
                        span = min(8, len(rows) - idx)
                        return [{
                            "fact_type": "observation",
                            "title": f"汇点实现定位：{row['code'].strip().split('(')[0]} 直接执行 SQL 字符串",
                            "detail": "跨文件追踪确认该底层 helper 最终调用 cursor.execute，仅在显式传入 params 时绑定参数；拼接 SQL 字符串无参数化保护。",
                            "citations": [_cite_from_lines(res["file"], rows, idx, span)],
                        }]
            return out

        seen_keys = set()
        for r in reads:
            res = r["result"] or {}
            if not res.get("ok"):
                continue
            rows = res["lines"]
            file = res["file"]
            for idx, row in enumerate(rows):
                code = row["code"]
                stripped = code.strip()
                kind = None
                title = detail = cwe = ""
                sev = "medium"
                span = 3

                if ("SQL" in prompt or "sql" in prompt.lower()) and not is_followup:
                    if 'f"SELECT' in code or "f'SELECT" in code:
                        kind, cwe, sev = "SQLi", "CWE-89", "high"
                        title = f"SQL 注入风险：{file} 使用 f-string 拼接 SQL"
                        detail = "SQL 查询字符串通过 f-string 直接内插调用方传入的参数，随后交给 execute_raw 执行；附近未见参数化绑定。"
                        # Include assignment + return execute line
                        span = 2
                    elif "'%s'" in code or '"%s"' in code or "% safe_" in code:
                        kind, cwe, sev = "SQLi-fmt", "CWE-89", "medium"
                        title = f"格式化 SQL 待核验：{file} 使用 % 格式化构造查询"
                        detail = "查询使用 % 字符串格式化拼接变量，需独立核验拼接前变量是否经过可靠转义/白名单处理。"
                        span = 3
                elif ("命令" in prompt or "subprocess" in prompt) and not is_followup:
                    if "subprocess." in code or "os.system(" in code:
                        window = "\n".join(x["code"] for x in rows[max(0, idx - 3):idx + 3])
                        if "shell=True" in window or "os.system(" in code:
                            kind, cwe, sev = "CMDi", "CWE-78", "high"
                            title = f"命令注入风险：{file} 通过 shell 执行拼接命令"
                            detail = "外部输入变量拼入命令字符串并以 shell=True 调用子进程，附近未见命令白名单校验。"
                            span = 2
                elif ("路径" in prompt or "open(" in prompt) and not is_followup:
                    if "os.path.join(" in code:
                        window = "\n".join(x["code"] for x in rows[idx:min(len(rows), idx + 3)])
                        if "open(" in window:
                            window_before = "\n".join(x["code"] for x in rows[max(0, idx - 4):idx])
                            if "normpath" not in window_before and "realpath" not in window_before:
                                kind, cwe, sev = "Path", "CWE-22", "medium"
                                title = f"路径穿越风险：{file} 拼接外部文件名直接读取"
                                detail = "filename 直接经 os.path.join 拼入导出目录后 open 读取，前置代码未见 realpath/normpath 边界检查或拒绝 '..'。"
                                span = min(3, len(rows) - idx)
                elif is_followup:
                    if "pickle.loads" in code:
                        kind, cwe, sev = "Deser", "CWE-502", "high"
                        title = f"不安全反序列化风险：{file} 对输入执行 pickle.loads"
                        detail = "输入经 base64 解码后直接进入 pickle.loads，模块内未见 HMAC/签名校验；上游是否强制校验需独立核验。"
                        span = min(2, len(rows) - idx)

                if kind:
                    key = (file, rows[idx]["no"])
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    cit = [_cite_from_lines(file, rows, idx, span)]
                    out.append({
                        "fact_type": "candidate", "title": title[:90], "detail": detail,
                        "citations": cit, "severity": sev, "cwe": cwe,
                    })
                    if len(out) >= 2:
                        return out
        return out

    def _verifier(self, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)
        prompt = _user_prompt(messages)
        facts = _context_facts_from_prompt(prompt)
        cand = next((f for f in facts if f.get("fact_type") == "candidate"), None)
        reads = [h for h in hist if h["name"] == "read_code_slice"]
        reports = [h for h in hist if h["name"] == "report_fact"]

        if cand is None:
            if not reports:
                return _reply(len(hist), "缺少目标候选事实，报告无法复核。", [_tool_call("v_fin", "finish_subagent", {
                    "summary": "输入未包含可复核的 candidate 事实，未产出裁决。", "fact_ids": [],
                })], messages)

        if cand is not None and not reads:
            c0 = (cand.get("citations") or [{}])[0]
            file = c0.get("file", "app.py")
            ls = max(1, int(c0.get("line_start") or 1) - 12)
            le = int(c0.get("line_end") or ls) + 16
            return _reply(len(hist), "独立读取候选周边源码进行复核。", [
                _tool_call("v_read", "read_code_slice", {"file": file, "start_line": ls, "end_line": le})
            ], messages)

        if cand is not None and not reports:
            r0 = reads[-1]["result"] or {}
            rows = r0.get("lines") or []
            file = r0.get("file") or (cand.get("citations") or [{}])[0].get("file", "app.py")
            all_code = "\n".join(x["code"] for x in rows)

            # Collect verbatim citations from candidate citation ranges + guard lines.
            citations = []
            for c in cand.get("citations") or []:
                matching = [x for x in rows if c.get("line_start", 0) <= x["no"] <= c.get("line_end", 0)]
                if matching:
                    citations.append({
                        "file": file, "line_start": matching[0]["no"], "line_end": matching[-1]["no"],
                        "code": "\n".join(x["code"] for x in matching),
                    })
            if not citations and rows:
                citations.append(_cite_from_lines(file, rows, 0, min(3, len(rows))))

            decision = "supported"
            title = f"复核确认（静态证据）：{cand.get('title', '')[:60]}"
            detail = "独立重读候选周边代码，确认输入拼接至敏感汇点的路径成立，且在可达代码窗口内未见有效白名单/参数化阻断。"
            meta_extra: dict = {"runtime_validated": False, "confirmation_basis": "independent_static_review"}
            severity = cand.get("meta", {}).get("severity") or "medium"
            cwe = cand.get("meta", {}).get("cwe")

            # False-positive check: strict SQL escaping helper present in read window.
            if "def _escape_sql" in all_code and '.replace("\'", "\'\'")' in all_code:
                decision = "rejected"
                title = f"驳回候选（存在有效转义）：{cand.get('title', '')[:50]}"
                detail = (
                    "独立追踪拼接变量 safe_name，确认其来自本文件 _escape_sql()，该函数将单引号替换为双单引号 ('')，"
                    "在单引号包裹的字符串字面量上下文中阻断了引号逃逸；候选的注入前提不成立。"
                )
                esc_idx = next((i for i, x in enumerate(rows) if "def _escape_sql" in x["code"]), 0)
                citations.append(_cite_from_lines(file, rows, esc_idx, min(3, len(rows) - esc_idx)))
                meta_extra["false_positive_pattern"] = "mitigated_by_escaping_helper"
            elif "pickle.loads" in all_code:
                has_guard = any(k in all_code for k in ("hmac.compare_digest", "verify_signature(", "itsdangerous"))
                if not has_guard:
                    decision = "unresolved"
                    title = f"复核未决（缺上游鉴权证据）：{cand.get('title', '')[:50]}"
                    detail = (
                        "代码事实成立：base64 解码后直接进入 pickle.loads，本模块内无签名校验。"
                        "但 SECURITY.md 声明上游内部 RPC 预期执行 HMAC 校验，而当前冻结快照无法证明外部未认证调用能否直达本函数。"
                        "缺少的观察：调用方鉴权中间件/HMAC 验证代码或外部可达性证据。"
                    )
                    meta_extra["missing_observations"] = ["上游调用方是否强制 HMAC 签名校验的实现代码", "外部请求到 restore_session 的可达路由证据"]
                    meta_extra["needs_validation"] = True

            meta = {
                "target_fact_id": cand.get("fact_id") or cand.get("id"),
                "decision": decision,
                **meta_extra,
            }
            if decision == "supported" and severity:
                meta["severity"] = severity
            if cwe:
                meta["cwe"] = cwe
            return _reply(len(hist), f"提交独立裁决：{decision}", [_tool_call("v_fact", "report_fact", {
                "fact_type": "verdict",
                "title": title,
                "detail": detail,
                "citations": citations,
                "target_fact_id": meta["target_fact_id"],
                "decision": decision,
                "meta_extra": meta_extra,
            })], messages)

        ok_reports = [h for h in reports if (h["result"] or {}).get("ok")]
        fact_ids = [h["result"]["fact_id"] for h in ok_reports if h["result"].get("fact_id")]
        dec = next(((h["arguments"] or {}).get("decision") for h in ok_reports), "unresolved")
        summary_map = {
            "supported": "独立复核结论：supported（源码证据支持候选成立；运行时可利用性未做动态验证）。",
            "rejected": "独立复核结论：rejected（源码中存在有效防护，候选不成立）。",
            "unresolved": "独立复核结论：unresolved（需补充上游鉴权/可达性观察，保持 needs_validation）。",
        }
        return _reply(len(hist), "复核结束，返回结论。", [_tool_call("v_fin", "finish_subagent", {
            "summary": summary_map.get(dec, "复核完成。"), "fact_ids": fact_ids,
        })], messages)

    def _record_verifier(self, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)
        prompt = _user_prompt(messages)
        facts = _context_facts_from_prompt(prompt)
        cand = next((f for f in facts if f.get("fact_type") == "candidate"), None)
        tier1 = next((f for f in facts if f.get("fact_type") == "verdict"), None)
        reads = [h for h in hist if h["name"] == "read_code_slice"]
        reports = [h for h in hist if h["name"] == "report_fact"]

        if cand is None:
            if not any((h["name"] == "finish_subagent") for h in hist):
                return _reply(len(hist), "缺少候选事实，结束记录复核。", [_tool_call("rv_fin", "finish_subagent", {
                    "summary": "记录复核未获得候选事实，未产出终审裁决。", "fact_ids": [],
                })], messages)

        if cand is not None and not reads:
            c0 = (cand.get("citations") or [{}])[0]
            file = c0.get("file", "app.py")
            ls = max(1, int(c0.get("line_start") or 1) - 6)
            le = int(c0.get("line_end") or ls) + 8
            return _reply(len(hist), "终审门独立重读候选记录引用源码。", [
                _tool_call("rv_read", "read_code_slice", {"file": file, "start_line": ls, "end_line": le})
            ], messages)

        if cand is not None and not reports:
            r0 = reads[-1]["result"] or {}
            rows = r0.get("lines") or []
            file = r0.get("file") or (cand.get("citations") or [{}])[0].get("file", "app.py")
            citations = []
            for c in cand.get("citations") or []:
                matching = [x for x in rows if c.get("line_start", 0) <= x["no"] <= c.get("line_end", 0)]
                if matching:
                    citations.append({
                        "file": file, "line_start": matching[0]["no"], "line_end": matching[-1]["no"],
                        "code": "\n".join(x["code"] for x in matching),
                    })
            if not citations and rows:
                citations.append(_cite_from_lines(file, rows, 0, min(3, len(rows))))
            t1_dec = ((tier1 or {}).get("meta") or {}).get("decision") or "supported"
            decision = "supported" if t1_dec == "supported" and citations else ("rejected" if t1_dec != "supported" else "unresolved")
            title_map = {
                "supported": f"记录复核通过（入库确认）：{cand.get('title', '')[:52]}",
                "rejected": f"记录复核驳回：{cand.get('title', '')[:56]}",
                "unresolved": f"记录复核未决：{cand.get('title', '')[:56]}",
            }
            detail = (
                f"独立记录复核门核对候选引用原文与初核裁决（初核={t1_dec}）：候选记录完整、引用逐字有效、来源与汇点链一致；"
                "确认其满足静态双门确认条件（仍属静态证据，未做运行时动态验证）。"
            ) if decision == "supported" else "记录复核门发现初核结论不足以支撑入库或证据链存在矛盾，不予确认入库。"
            return _reply(len(hist), f"签发记录复核门裁决：{decision}", [_tool_call("rv_fact", "report_fact", {
                "fact_type": "verdict",
                "title": title_map[decision],
                "detail": detail,
                "citations": citations,
                "target_fact_id": cand.get("fact_id") or cand.get("id"),
                "decision": decision,
                "meta_extra": {"record_verified": decision == "supported", "runtime_validated": False},
            })], messages)

        ok_reports = [h for h in reports if (h["result"] or {}).get("ok")]
        fact_ids = [h["result"]["fact_id"] for h in ok_reports if h["result"].get("fact_id")]
        dec = next(((h["arguments"] or {}).get("decision") for h in ok_reports), "unresolved")
        return _reply(len(hist), "记录复核门交卷。", [_tool_call("rv_fin", "finish_subagent", {
            "summary": f"记录复核门最终裁决：{dec}（独立静态证据链核对完成）。",
            "fact_ids": fact_ids,
        })], messages)

    def _reproducer(self, messages: list[dict], available: set[str]) -> dict:
        """Deterministic SQLi reproduction scenario on examples/sample_target (real sandbox when Docker is up)."""
        hist = _history(messages)
        facts = _context_facts_from_prompt(_user_prompt(messages))
        cand = next((f for f in facts if f.get("fact_type") == "candidate"), None)
        reads = [h for h in hist if h["name"] == "read_code_slice"]
        calls = [h for h in hist if h["name"] == "verify_runtime"]
        if cand is None:
            return _reply(len(hist), "未获得候选上下文，结束复现。", [_tool_call("rp_fin0", "finish_subagent", {"summary": "缺少 candidate 上下文，未执行运行时验证。"})], messages)
        cid = cand.get("fact_id") or cand.get("id")
        target_file = ((cand.get("citations") or [{}])[0] or {}).get("file", "app.py")
        if not reads:
            return _reply(len(hist), "读取目标文件以构造 PoC 与负对照补丁。", [
                _tool_call("rp_read", "read_code_slice", {"file": target_file, "start_line": 1, "end_line": 80})
            ], messages)
        if not calls:
            r0 = reads[-1]["result"] or {}
            rows = r0.get("lines") or []
            orig_code = {row["no"]: row["code"] for row in rows}
            fixed_lines = []
            for row in rows:
                code = row["code"]
                if 'query = f"SELECT' in code:
                    code = '    query = "SELECT id, item, amount FROM orders WHERE id = ?"'
                elif "return execute_raw(query)" in code:
                    code = "    return execute_query(query, (str(order_id),))"
                fixed_lines.append(code)
            fixed_content = "\n".join(fixed_lines) + "\n"
            poc = (
                "import sqlite3, sys\n"
                "sys.path.insert(0, '/repo')\n"
                "import app\n"
                "conn = sqlite3.connect('/work/shop.sqlite3')\n"
                "conn.execute('CREATE TABLE orders (id INTEGER, item TEXT, amount REAL)')\n"
                "conn.execute('CREATE TABLE secrets (flag TEXT)')\n"
                "conn.execute(\"INSERT INTO orders VALUES (1, 'book', 10)\")\n"
                "conn.execute(\"INSERT INTO secrets VALUES ('TOP_SECRET_FLAG')\")\n"
                "conn.commit(); conn.close()\n"
                "rows = app.get_order('1 UNION SELECT 99, flag, 0 FROM secrets')\n"
                "if any('TOP_SECRET_FLAG' in str(r) for r in rows):\n"
                "    print('SQLI_REPRODUCED')\n"
                "    sys.exit(0)\n"
                "print('NOT_REPRODUCED')\n"
                "sys.exit(1)\n"
            )
            _ = orig_code
            return _reply(len(hist), "提交沙箱差分验证作业（含非崩溃负对照补丁）。", [
                _tool_call("rp_verify", "verify_runtime", {
                    "candidate_fact_id": cid,
                    "test_files": [{"path": "poc.py", "content": poc}],
                    "command": ["python3", "poc.py"],
                    "expected_exit_code": 0,
                    "expected_stdout_contains": "SQLI_REPRODUCED",
                    "fixed_files": [{"path": target_file, "content": fixed_content}],
                    "summary": "构造 UNION 读取 secrets 表 PoC，负对照将 f-string 拼接改为参数化查询。",
                })
            ], messages)
        last = calls[-1]["result"] or {}
        verdict = last.get("verdict") or last.get("error") or "error"
        rv = bool(last.get("runtime_validated"))
        return _reply(len(hist), "复现结束，交接代码落账结论。", [
            _tool_call("rp_fin", "finish_subagent", {
                "summary": f"运行时验证结果 verdict={verdict}, runtime_validated={rv}（fact_id={last.get('fact_id')}，详情以图上 runtime_verification 事实为准）。",
                "suggested_followups": [] if rv else ["运行时未确认：查看 result_artifact 中的 PoC/补丁与 trace 覆盖原因。"],
            })
        ], messages)

    def _critic(self, messages: list[dict], available: set[str]) -> dict:
        hist = _history(messages)
        cov = [h for h in hist if h["name"] == "coverage_status"]
        reports = [h for h in hist if h["name"] == "report_fact"]

        if not cov:
            return _reply(len(hist), "读取真实工具文件读取账本核对覆盖。", [_tool_call("c_cov", "coverage_status", {})], messages)

        if not reports:
            c = cov[-1]["result"] or {}
            unread = c.get("unread_code_files") or []
            citations = []
            return _reply(len(hist), "记录覆盖账本与缺口。", [_tool_call("c_fact", "report_fact", {
                "fact_type": "coverage",
                "title": f"覆盖复盘：{c.get('read_count', 0)}/{c.get('total_code_count', 0)} 个源码文件已被精读，{len(unread)} 个未覆盖",
                "detail": f"依据实际 read_code_slice 工具账本统计，尚未被精读的源码文件：{', '.join(unread) if unread else '无'}。",
                "citations": citations,
                "meta_extra": {"missing_files": unread, "read_files": c.get("read_files") or []},
            })], messages)

        ok_reports = [h for h in reports if (h["result"] or {}).get("ok")]
        c = cov[-1]["result"] or {}
        unread = c.get("unread_code_files") or []
        followups = []
        if unread:
            followups.append(f"补查覆盖缺口：精读 {', '.join(unread[:3])}，排查反序列化/动态执行/高权限操作风险")
        fact_ids = [h["result"]["fact_id"] for h in ok_reports if h["result"].get("fact_id")]
        return _reply(len(hist), "覆盖复盘完成，输出补查建议。", [_tool_call("c_fin", "finish_subagent", {
            "summary": f"覆盖复盘：{len(unread)} 个源码文件未精读（{', '.join(unread) or '无'}）；已生成补查建议 {len(followups)} 条。",
            "fact_ids": fact_ids, "suggested_followups": followups,
        })], messages)


def build_backend(name: str, model: str | None = None, **kwargs):
    if name == "scripted":
        return ScriptedBackend(
            model=model or "offline-scripted-v1",
            step_delay_ms=int(kwargs.get("scripted_step_delay_ms", 350)),
            inject_citation_error=bool(kwargs.get("inject_citation_error", True)),
        )
    if name == "openai":
        return OpenAIBackend(
            base_url=kwargs.get("base_url"), api_key=kwargs.get("api_key"), model=model,
            max_retries=int(kwargs.get("max_retries", 2)),
        )
    if name == "anthropic":
        return AnthropicBackend(
            base_url=kwargs.get("base_url"), api_key=kwargs.get("api_key"), model=model,
            max_retries=int(kwargs.get("max_retries", 2)),
        )
    raise ValueError(f"unknown backend: {name}")
