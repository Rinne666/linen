"""Sandbox run receipts and deterministic reproduction evaluation."""
from __future__ import annotations

# Ported from Cairn agentcore sandbox (2026-12-25); imports adapted to agentloop.

from dataclasses import asdict, dataclass, field
from typing import Any

from ._compat import digest_json


@dataclass
class SandboxReceipt:
    """Evidence returned by a sandbox backend for one command execution.

    ``stdout_sha256``/``stderr_sha256``/``*_bytes`` cover the *retained*
    (output-capped) bytes; raw bytes are available in-process through
    ``stdout_data``/``stderr_data`` and are never serialized inline.
    """

    exit_code: int | None
    stdout_preview: str
    stderr_preview: str
    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int
    timed_out: bool
    duration_ms: int
    policy_digest: str
    image: str
    isolation: str
    truncated: bool = False
    extra: dict[str, Any] = field(default_factory=dict)
    stdout_text: str = field(default="", repr=False)
    stdout_data: bytes = field(default=b"", repr=False)
    stderr_data: bytes = field(default=b"", repr=False)
    backend: str = "docker"
    runtime: str | None = None
    isolation_class: str | None = None
    image_id: str | None = None
    container_name: str | None = None
    command: tuple[str, ...] = ()
    bundle_sha256: str | None = None
    attestation: dict[str, Any] = field(default_factory=dict)
    cleanup: dict[str, Any] = field(default_factory=dict)
    oom_killed: bool = False
    started_at: str | None = None
    finished_at: str | None = None
    schema_version: str = "agentloop.sandbox-receipt.v1"

    def stdout_payload(self) -> bytes:
        return self.stdout_data if self.stdout_data else self.stdout_text.encode("utf-8")

    def stderr_payload(self) -> bytes:
        return self.stderr_data if self.stderr_data else self.stderr_preview.encode("utf-8")

    @property
    def cleanup_failed(self) -> bool:
        return self.cleanup.get("ok") is False

    @property
    def attestation_verified(self) -> bool:
        return bool(self.attestation.get("verified"))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("stdout_text", None)
        data.pop("stdout_data", None)
        data.pop("stderr_data", None)
        data["command"] = list(self.command)
        return data

    def digest(self) -> str:
        return digest_json(self.to_dict())


def evaluate_reproduction(
    receipt: SandboxReceipt,
    *,
    expected_exit_code: int,
    expected_stdout_contains: str | None = None,
    require_marker: bool = True,
) -> dict[str, Any]:
    """Decide whether a receipt satisfies the stated reproduction expectation."""
    marker = expected_stdout_contains
    text = receipt.stdout_text if receipt.stdout_text else receipt.stdout_preview
    marker_found = bool(marker) and isinstance(marker, str) and marker in text
    cleanup_failed = receipt.cleanup_failed
    exit_matches = (not receipt.timed_out) and receipt.exit_code == int(expected_exit_code)
    marker_required = bool(require_marker)
    marker_ok = (not marker_required) or (bool(marker) and marker_found)
    passed = exit_matches and marker_ok and not cleanup_failed
    reason: str | None = None
    if receipt.timed_out:
        reason = "sandbox execution timed out"
    elif cleanup_failed:
        reason = "sandbox cleanup failed: " + "; ".join(receipt.cleanup.get("errors") or ["unknown"])
    elif not exit_matches:
        reason = f"exit code {receipt.exit_code} does not match expected {expected_exit_code}"
    elif marker_required and not marker:
        reason = "stdout marker is required but expectation does not define one"
    elif marker_required and not marker_found:
        reason = f"expected stdout marker not found: {marker!r}"
    return {
        "passed": passed,
        "expected_exit_code": int(expected_exit_code),
        "exit_code": receipt.exit_code,
        "timed_out": bool(receipt.timed_out),
        "cleanup_failed": cleanup_failed,
        "marker_required": marker_required,
        "expected_stdout_contains": marker,
        "marker_found": marker_found,
        "failure_reason": reason,
    }
