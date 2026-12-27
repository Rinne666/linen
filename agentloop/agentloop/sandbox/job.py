"""Declarative sandbox job specification (single run or vuln/fix differential)."""
from __future__ import annotations

# Ported from Cairn agentcore sandbox (2026-12-25); imports adapted to agentloop.

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._compat import ConfigError, digest_json
from .policy import (
    SandboxError,
    SandboxPolicy,
    bundle_manifest,
    snapshot_tree_digest,
)

SCHEMA_JOB = "agentloop.sandbox-job.v1"
_JOB_KEYS = {"schema_version", "description", "snapshot", "fixed_snapshot",
             "test_files", "command", "expectation", "policy"}
_EXPECTATION_KEYS = {"expected_exit_code", "expected_stdout_contains", "require_marker"}
MAX_JOB_FILE_BYTES = 512 * 1024


class SandboxJobError(ConfigError):
    """Invalid sandbox job specification."""


@dataclass(frozen=True)
class SandboxJob:
    snapshot: Path
    fixed_snapshot: Path | None
    files: tuple[dict[str, str], ...]
    command: tuple[str, ...]
    expected_exit_code: int
    expected_stdout_contains: str | None
    require_marker: bool
    policy: SandboxPolicy
    description: str = ""

    @property
    def has_fixed(self) -> bool:
        return self.fixed_snapshot is not None

    def expectation(self) -> dict[str, Any]:
        return {
            "expected_exit_code": self.expected_exit_code,
            "expected_stdout_contains": self.expected_stdout_contains,
            "require_marker": self.require_marker,
        }

    def normalized(self) -> dict[str, Any]:
        """Host-independent job semantics; snapshot contents are bound separately."""
        return {
            "schema_version": SCHEMA_JOB,
            "description": self.description,
            "test_files": [{"path": f["path"], "content": f["content"]} for f in self.files],
            "command": list(self.command),
            "expectation": self.expectation(),
            "policy": self.policy.to_dict(),
        }

    def digest(self) -> str:
        return digest_json(self.normalized())

    def snapshot_digests(self) -> dict[str, str]:
        digests = {"vulnerable": snapshot_tree_digest(self.snapshot)}
        if self.fixed_snapshot is not None:
            digests["fixed"] = snapshot_tree_digest(self.fixed_snapshot)
        return digests


def _resolve_snapshot(base: Path, value: Any, field: str, *, required: bool) -> Path | None:
    if value is None:
        if required:
            raise SandboxJobError(f"{field} is required")
        return None
    if not isinstance(value, str) or not value.strip():
        raise SandboxJobError(f"{field} must be a non-empty path string")
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = base / candidate
    candidate = candidate.resolve()
    if not candidate.is_dir():
        raise SandboxJobError(f"{field} directory does not exist: {candidate}")
    return candidate


def load_job_file(path: str | Path) -> SandboxJob:
    job_path = Path(path).resolve()
    try:
        raw_bytes = job_path.read_bytes()
    except OSError as exc:
        raise SandboxJobError(f"cannot read sandbox job: {exc}") from exc
    if len(raw_bytes) > MAX_JOB_FILE_BYTES:
        raise SandboxJobError(f"sandbox job exceeds {MAX_JOB_FILE_BYTES} bytes")
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxJobError(f"sandbox job is not valid JSON: {exc}") from exc
    return job_from_dict(raw, base_dir=job_path.parent, source=str(job_path))


def job_from_dict(raw: Any, *, base_dir: str | Path, source: str = "<job>") -> SandboxJob:
    if not isinstance(raw, dict):
        raise SandboxJobError("sandbox job must be a JSON object")
    unknown = sorted(set(raw) - _JOB_KEYS)
    if unknown:
        raise SandboxJobError(f"unknown sandbox job field(s): {', '.join(unknown)}")
    version = raw.get("schema_version", SCHEMA_JOB)
    if version != SCHEMA_JOB:
        raise SandboxJobError(f"unsupported sandbox job schema_version: {version!r}")
    base = Path(base_dir).resolve()

    description = raw.get("description", "")
    if not isinstance(description, str) or len(description) > 2000:
        raise SandboxJobError("description must be a string (max 2000 chars)")

    snapshot = _resolve_snapshot(base, raw.get("snapshot"), "snapshot", required=True)
    fixed_snapshot = _resolve_snapshot(base, raw.get("fixed_snapshot"), "fixed_snapshot", required=False)
    assert snapshot is not None
    if fixed_snapshot is not None and fixed_snapshot == snapshot:
        raise SandboxJobError("fixed_snapshot must differ from snapshot")

    policy_raw = raw.get("policy", {})
    if not isinstance(policy_raw, dict):
        raise SandboxJobError("policy must be a JSON object")
    try:
        policy = SandboxPolicy.from_dict(
            policy_raw, resolve_path=lambda p: str((base / p).resolve()))
    except SandboxError as exc:
        raise SandboxJobError(f"invalid policy in {source}: {exc}") from exc

    raw_files = raw.get("test_files")
    try:
        validated_files = policy.validate_bundle(raw_files)
    except SandboxError as exc:
        raise SandboxJobError(f"invalid test_files in {source}: {exc}") from exc
    files = tuple({"path": f["path"], "content": f["content"]} for f in validated_files)

    try:
        command = tuple(policy.validate_command(raw.get("command")))
    except SandboxError as exc:
        raise SandboxJobError(f"invalid command in {source}: {exc}") from exc

    expectation = raw.get("expectation", {})
    if not isinstance(expectation, dict):
        raise SandboxJobError("expectation must be a JSON object")
    unknown_exp = sorted(set(expectation) - _EXPECTATION_KEYS)
    if unknown_exp:
        raise SandboxJobError(f"unknown expectation field(s): {', '.join(unknown_exp)}")
    expected_exit_code = expectation.get("expected_exit_code", 0)
    if isinstance(expected_exit_code, bool) or not isinstance(expected_exit_code, int) \
            or not 0 <= expected_exit_code <= 255:
        raise SandboxJobError("expected_exit_code must be an integer in 0..255")
    require_marker = expectation.get("require_marker", True)
    if not isinstance(require_marker, bool):
        raise SandboxJobError("require_marker must be a boolean")
    marker = expectation.get("expected_stdout_contains")
    if require_marker:
        if not isinstance(marker, str) or not marker or len(marker) > 500:
            raise SandboxJobError(
                "expected_stdout_contains must be a non-empty string (max 500) when require_marker is true")
    elif marker is not None:
        if not isinstance(marker, str) or len(marker) > 500:
            raise SandboxJobError("expected_stdout_contains must be a string (max 500)")
        if marker == "":
            marker = None

    return SandboxJob(
        snapshot=snapshot,
        fixed_snapshot=fixed_snapshot,
        files=files,
        command=command,
        expected_exit_code=expected_exit_code,
        expected_stdout_contains=marker,
        require_marker=require_marker,
        policy=policy,
        description=description,
    )


def manifest_for_job(job: SandboxJob) -> dict[str, Any]:
    """Small summary for output artefacts (never includes test file contents)."""
    return {
        "schema_version": SCHEMA_JOB,
        "description": job.description,
        "job_digest": job.digest(),
        "test_files": bundle_manifest(job.policy.validate_bundle(
            [{"path": f["path"], "content": f["content"]} for f in job.files])),
        "command": list(job.command),
        "expectation": job.expectation(),
        "policy_digest": job.policy.digest(),
    }
