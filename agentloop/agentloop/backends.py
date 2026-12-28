"""Model backends for agentloop: OpenAI-compatible and Anthropic.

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


def build_backend(name: str, model: str | None = None, **kwargs):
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
