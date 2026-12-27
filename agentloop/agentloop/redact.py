"""SEC7: single secret-redaction policy for events, artifacts, reports and logs.

Applied before persistence; never mutates in-memory graph facts needed for logic
(only the serialized copies written to disk/API are redacted).
"""
from __future__ import annotations

import re

_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*['\"]?bearer\s+)[A-Za-z0-9._~+/=-]{4,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key\s*[:=]\s*['\"]?)[^\s,'\";]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key\s*[:=]\s*['\"]?)[^\s,'\";]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:access[_-]?)?token\s*[:=]\s*['\"]?)[A-Za-z0-9._~+/=-]{4,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\n;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)[^\n]+"), r"\1[REDACTED]"),
]


def redact_text(text: str, secrets: tuple[str, ...] | list[str] = ()) -> str:
    if not isinstance(text, str) or not text:
        return text
    out = text
    for secret in secrets or ():
        if isinstance(secret, str) and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    for rx, repl in _PATTERNS:
        out = rx.sub(repl, out)
    return out


def redact_data(value, secrets: tuple[str, ...] | list[str] = ()):
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, dict):
        return {k: redact_data(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_data(v, secrets) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_data(v, secrets) for v in value)
    return value


def redact_bytes(data: bytes, secrets: tuple[str, ...] | list[str] = ()) -> bytes:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    cleaned = redact_text(text, secrets)
    return data if cleaned == text else cleaned.encode("utf-8")
