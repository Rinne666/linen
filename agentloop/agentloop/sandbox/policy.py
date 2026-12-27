"""Declarative, fail-closed sandbox policy for code-audit execution.

A policy is the single source of truth for *how* untrusted reproduction code
may run.  It is validated at construction time, can be round-tripped through
JSON, and is content-addressed via :meth:`SandboxPolicy.digest`.  There is no
"best effort" or host-fallback mode: any request that would weaken isolation
is rejected before a container exists.
"""
from __future__ import annotations

# Ported from Cairn agentcore sandbox (2026-12-25); imports adapted to agentloop.

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, fields
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable

from ._compat import AgentCoreError, canonical_json, digest_json, sha256_hex


class SandboxError(AgentCoreError):
    """Sandbox refused or failed to run."""


class SandboxUnavailable(SandboxError):
    """Configured sandbox backend/daemon/image/runtime is not available."""


class SandboxAttestationError(SandboxError):
    """Inspect-time attestation proved the container differs from policy."""


class BundleError(SandboxError):
    """The reproduction bundle violates bundle constraints."""


_RUNTIME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}$")
_MEMORY_RE = re.compile(r"^[1-9][0-9]{0,9}[bkmgBKMG]?$")
_CPUS_RE = re.compile(r"^[0-9]{1,2}(\.[0-9]{1,4})?$")
_USER_RE = re.compile(r"^([0-9]{1,7}):([0-9]{1,7})$")
_COMMAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SECCOMP_DEFAULT_ACTIONS = {
    "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS",
    "SCMP_ACT_KILL_THREAD", "SCMP_ACT_TRAP", "SCMP_ACT_LOG",
}


def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SandboxError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise SandboxError(f"{name} out of range [{minimum}, {maximum}]")
    return value


def parse_memory_bytes(spec: Any) -> int:
    """Parse Docker-style memory sizes ("256m", "1g", "65536b")."""
    if not isinstance(spec, str) or not _MEMORY_RE.match(spec):
        raise SandboxError(f"invalid memory size: {spec!r}")
    unit = spec[-1].lower()
    if unit in {"b", "k", "m", "g"}:
        number = int(spec[:-1])
        scale = {"b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[unit]
    else:
        number = int(spec)
        scale = 1
    return number * scale


def parse_cpu_decimal(spec: Any) -> Decimal:
    if not isinstance(spec, str) or not _CPUS_RE.match(spec):
        raise SandboxError(f"invalid cpus value: {spec!r}")
    try:
        value = Decimal(spec)
    except InvalidOperation as exc:  # pragma: no cover - regex guards this
        raise SandboxError(f"invalid cpus value: {spec!r}") from exc
    if value <= 0 or value > 64:
        raise SandboxError("cpus must be in (0, 64]")
    return value


def isolation_class_for(runtime: str) -> str:
    """Classify the *claimed* runtime; attestation still checks it is observed."""
    if runtime == "runc":
        return "shared-kernel-container"
    if runtime == "runsc":
        return "gvisor-userspace-kernel"
    if runtime in {"kata", "kata-runtime", "firecracker", "microvm"} or runtime.startswith("kata-"):
        return "microvm"
    return "unknown-runtime"


def validate_relative_path(path: Any) -> str:
    if not isinstance(path, str) or not path or len(path) > 200:
        raise BundleError("test file path must be a non-empty string (max 200 chars)")
    if "\x00" in path or "\n" in path or "\r" in path or "\\" in path:
        raise BundleError(f"test file path contains forbidden characters: {path!r}")
    if path.startswith("/"):
        raise BundleError(f"test file path must be relative: {path!r}")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise BundleError(f"test file path has invalid segments: {path!r}")
    return path


def _seccomp_profile_sha256(path: str) -> str:
    p = Path(path)
    if not p.is_absolute():
        raise SandboxError("seccomp_profile must be an absolute path")
    if any(ch in path for ch in (",", "\n", "\r", "\x00")):
        raise SandboxError("seccomp_profile path contains forbidden characters")
    try:
        if p.is_symlink() or not p.is_file():
            raise SandboxError(f"seccomp_profile is not a regular file: {path}")
        size = p.stat().st_size
        if size < 2 or size > 262144:
            raise SandboxError("seccomp_profile size out of range (2..262144 bytes)")
        raw = p.read_bytes()
    except OSError as exc:
        raise SandboxError(f"cannot read seccomp_profile: {exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxError(f"seccomp_profile is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise SandboxError("seccomp_profile must be a JSON object")
    default_action = doc.get("defaultAction")
    if default_action not in _SECCOMP_DEFAULT_ACTIONS:
        raise SandboxError("seccomp_profile must set a restrictive defaultAction")
    syscalls = doc.get("syscalls")
    if syscalls is not None and not isinstance(syscalls, list):
        raise SandboxError("seccomp_profile syscalls must be a list")
    return sha256_hex(raw)


@dataclass(frozen=True)
class SandboxPolicy:
    """Immutable, validated execution policy.

    Every field either tightens isolation or bounds a resource.  ``network``,
    ``read_only_root``, ``no_new_privileges``, ``pull_policy`` and
    ``drop_capabilities`` are fixed at their safest values; attempts to relax
    them raise :class:`SandboxError` instead of silently degrading.
    """

    image: str = "python:3.12-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e"
    timeout_seconds: int = 60
    memory: str = "256m"
    cpus: str = "1.0"
    pids_limit: int = 128
    network: str = "none"
    user: str = "65532:65532"
    read_only_root: bool = True
    drop_capabilities: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True
    tmpfs_size: str = "64m"
    output_cap_bytes: int = 65536
    allowed_commands: tuple[str, ...] = ("python3", "python")
    pull_policy: str = "never"
    runtime: str = "runc"
    seccomp_profile: str | None = None
    max_bundle_files: int = 8
    max_bundle_bytes: int = 50_000
    log_max_bytes: int = 1_048_576
    nofile_limit: int = 256

    def __post_init__(self) -> None:
        if not isinstance(self.image, str) or not _IMAGE_RE.match(self.image):
            raise SandboxError("image must be a non-empty tagged image reference")
        last = self.image.rsplit("/", 1)[-1]
        if "@sha256:" not in self.image and ":" not in last:
            raise SandboxError("image must carry an explicit tag or @sha256 digest")
        if last.endswith(":latest"):
            raise SandboxError("image must not use the mutable ':latest' tag")
        if self.network != "none":
            raise SandboxError("sandbox policy requires network='none'")
        if self.read_only_root is not True:
            raise SandboxError("sandbox policy requires read_only_root=True")
        if self.no_new_privileges is not True:
            raise SandboxError("sandbox policy requires no_new_privileges=True")
        if self.pull_policy != "never":
            raise SandboxError("sandbox policy requires pull_policy='never'")
        if tuple(self.drop_capabilities) != ("ALL",):
            raise SandboxError("sandbox policy requires drop_capabilities=('ALL',)")
        _require_int(self.timeout_seconds, "timeout_seconds", 1, 3600)
        _require_int(self.pids_limit, "pids_limit", 16, 65536)
        _require_int(self.output_cap_bytes, "output_cap_bytes", 256, 4 * 1024 * 1024)
        _require_int(self.max_bundle_files, "max_bundle_files", 1, 32)
        _require_int(self.max_bundle_bytes, "max_bundle_bytes", 256, 1024 * 1024)
        _require_int(self.log_max_bytes, "log_max_bytes", 1_048_576, 64 * 1024 * 1024)
        _require_int(self.nofile_limit, "nofile_limit", 16, 65536)
        if self.output_cap_bytes > self.log_max_bytes:
            raise SandboxError("output_cap_bytes must not exceed log_max_bytes")
        memory_bytes = parse_memory_bytes(self.memory)
        if memory_bytes < 6 * 1024 * 1024 or memory_bytes > 64 * 1024 ** 3:
            raise SandboxError("memory out of range")
        tmpfs_bytes = parse_memory_bytes(self.tmpfs_size)
        if tmpfs_bytes < 1024 * 1024 or tmpfs_bytes > 1024 ** 3:
            raise SandboxError("tmpfs_size out of range")
        parse_cpu_decimal(self.cpus)
        if not isinstance(self.user, str):
            raise SandboxError("user must be a 'uid:gid' string")
        match = _USER_RE.match(self.user)
        if not match:
            raise SandboxError("user must be numeric 'uid:gid'")
        if int(match.group(1)) == 0 or int(match.group(2)) == 0:
            raise SandboxError("sandbox user must be non-root (uid and gid != 0)")
        if not isinstance(self.runtime, str) or not _RUNTIME_RE.match(self.runtime):
            raise SandboxError("runtime must be a simple registered runtime name")
        if not isinstance(self.allowed_commands, (tuple, list)) or not self.allowed_commands:
            raise SandboxError("allowed_commands must not be empty")
        commands = tuple(self.allowed_commands)
        if any(not isinstance(c, str) or not _COMMAND_RE.match(c) for c in commands):
            raise SandboxError("allowed_commands entries must be simple binary names")
        object.__setattr__(self, "allowed_commands", commands)
        object.__setattr__(self, "drop_capabilities", tuple(self.drop_capabilities))
        if self.seccomp_profile is not None:
            object.__setattr__(self, "_seccomp_sha256", _seccomp_profile_sha256(self.seccomp_profile))
        else:
            object.__setattr__(self, "_seccomp_sha256", None)

    # ------------------------------------------------------------------ props
    @property
    def isolation_class(self) -> str:
        return isolation_class_for(self.runtime)

    @property
    def memory_bytes(self) -> int:
        return parse_memory_bytes(self.memory)

    @property
    def tmpfs_bytes(self) -> int:
        return parse_memory_bytes(self.tmpfs_size)

    @property
    def nano_cpus(self) -> int:
        return int(parse_cpu_decimal(self.cpus) * Decimal(1_000_000_000))

    @property
    def seccomp_profile_sha256(self) -> str | None:
        return self._seccomp_sha256

    def verify_seccomp_profile(self) -> None:
        """Fail closed if the profile file changed after policy construction."""
        if self.seccomp_profile is None:
            return
        if _seccomp_profile_sha256(self.seccomp_profile) != self._seccomp_sha256:
            raise SandboxError("seccomp_profile content changed after policy validation")

    def digest(self) -> str:
        payload = asdict(self)
        payload["seccomp_profile_sha256"] = self._seccomp_sha256
        return digest_json(payload)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["allowed_commands"] = list(self.allowed_commands)
        data["drop_capabilities"] = list(self.drop_capabilities)
        return data

    @classmethod
    def field_names(cls) -> tuple[str, ...]:
        return tuple(f.name for f in fields(cls))

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        base: SandboxPolicy | None = None,
        resolve_path: Callable[[str], str] | None = None,
    ) -> "SandboxPolicy":
        """Strict overlay over ``base`` (defaults when omitted)."""
        if not isinstance(data, dict):
            raise SandboxError("sandbox policy must be a JSON object")
        allowed = set(cls.field_names())
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise SandboxError(f"unknown sandbox policy field(s): {', '.join(unknown)}")
        merged = (base or cls()).to_dict()
        merged.update(data)
        for key in ("allowed_commands", "drop_capabilities"):
            value = merged.get(key)
            if isinstance(value, list):
                merged[key] = tuple(value)
        profile = merged.get("seccomp_profile")
        if isinstance(profile, str) and resolve_path is not None and not os.path.isabs(profile):
            merged["seccomp_profile"] = resolve_path(profile)
        try:
            return cls(**merged)
        except TypeError as exc:
            raise SandboxError(f"invalid sandbox policy: {exc}") from exc

    # --------------------------------------------------------------- commands
    def validate_command(self, argv: Any) -> list[str]:
        if not isinstance(argv, (list, tuple)) or not argv or len(argv) > 16:
            raise SandboxError("command must be a non-empty argv array (max 16 items)")
        out: list[str] = []
        for arg in argv:
            if not isinstance(arg, str) or not arg or len(arg) > 500:
                raise SandboxError("command arguments must be non-empty strings (max 500 chars)")
            if any(ch in arg for ch in ("\x00", "\n", "\r")):
                raise SandboxError("command arguments must not contain control characters")
            out.append(arg)
        binary = os.path.basename(out[0])
        if binary not in self.allowed_commands:
            raise SandboxError(f"command binary is not allowed by policy: {out[0]!r}")
        if out[0].startswith("/") and not (out[0].startswith("/usr/bin/") or out[0].startswith("/usr/local/bin/")):
            raise SandboxError("command binary path must be on PATH or in /usr/bin or /usr/local/bin")
        for arg in out[1:]:
            if arg.startswith("/") and not (arg == "/work" or arg.startswith("/work/") or
                                            arg == "/repo" or arg.startswith("/repo/")):
                raise SandboxError(f"absolute path argument outside /work or /repo: {arg!r}")
            if ".." in arg.split("/"):
                raise SandboxError(f"path traversal in command argument: {arg!r}")
        return out

    # ---------------------------------------------------------------- bundles
    def validate_bundle(self, files: Any) -> list[dict[str, Any]]:
        """Validate test files and return normalized items with hashes."""
        if not isinstance(files, list) or not files:
            raise BundleError("test_files must be a non-empty array")
        if len(files) > self.max_bundle_files:
            raise BundleError(f"test_files exceeds {self.max_bundle_files} files")
        seen: set[str] = set()
        total = 0
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(files):
            if not isinstance(item, dict) or set(item) != {"path", "content"}:
                raise BundleError(f"test_files[{idx}] must contain exactly path and content")
            rel = validate_relative_path(item["path"])
            if rel in seen:
                raise BundleError(f"duplicate test file path: {rel}")
            content = item["content"]
            if not isinstance(content, str) or not content:
                raise BundleError(f"test_files[{idx}].content must be a non-empty string")
            raw = content.encode("utf-8")
            total += len(raw)
            if total > self.max_bundle_bytes:
                raise BundleError(f"test_files exceed {self.max_bundle_bytes} bytes")
            seen.add(rel)
            out.append({"path": rel, "content": content, "sha256": sha256_hex(raw), "size": len(raw)})
        return out


def bundle_manifest(validated: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"path": i["path"], "sha256": i["sha256"], "size": i["size"]} for i in validated]


def stage_bundle(workspace_dir: str | os.PathLike[str], validated: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Write a validated bundle into a fresh workspace without path escapes."""
    base = Path(workspace_dir).resolve()
    try:
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o1777)
    except OSError as exc:
        raise SandboxError(f"cannot prepare sandbox workspace: {exc}") from exc
    if base.is_symlink() or not base.is_dir():
        raise SandboxError("sandbox workspace must be a real directory")
    for item in validated:
        rel = validate_relative_path(item["path"])
        target = (base / rel).resolve()
        if base not in target.parents:
            raise BundleError(f"test file escapes sandbox workspace: {rel}")
        if target.exists():
            raise BundleError(f"test file already exists in workspace: {rel}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            parent_resolved = target.parent.resolve()
            if parent_resolved != base and base not in parent_resolved.parents:
                raise BundleError(f"test file parent escapes sandbox workspace: {rel}")
            target.write_bytes(item["content"].encode("utf-8"))
            os.chmod(target, 0o644)
        except OSError as exc:
            raise SandboxError(f"cannot stage test file {rel!r}: {exc}") from exc
    return bundle_manifest(validated)


def validate_labels(labels: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (labels or {}).items():
        if not isinstance(key, str) or not _LABEL_RE.match(key):
            raise SandboxError(f"invalid sandbox label key: {key!r}")
        if not isinstance(value, str) or len(value) > 200 or any(ch in value for ch in ("\n", "\r", "\x00")):
            raise SandboxError(f"invalid sandbox label value for {key!r}")
        out[key] = value
    return out


def snapshot_tree_digest(root: str | os.PathLike[str]) -> str:
    """Deterministic digest of a snapshot tree (files + symlink targets)."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise BundleError(f"snapshot directory missing: {base}")
    entries: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for dirname in list(dirnames):
            full = Path(dirpath) / dirname
            if full.is_symlink():
                entries.append({"path": full.relative_to(base).as_posix(), "symlink": os.readlink(full)})
                dirnames.remove(dirname)
        for filename in filenames:
            full = Path(dirpath) / filename
            rel = full.relative_to(base).as_posix()
            if full.is_symlink():
                entries.append({"path": rel, "symlink": os.readlink(full)})
            elif full.is_file():
                hasher = hashlib.sha256()
                size = 0
                with full.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        hasher.update(chunk)
                        size += len(chunk)
                entries.append({"path": rel, "sha256": hasher.hexdigest(), "size": size})
            else:
                raise BundleError(f"unsupported special file in snapshot: {rel}")
    if not entries:
        raise BundleError("snapshot has no regular files")
    entries.sort(key=lambda e: e["path"])
    return "snap_" + sha256_hex(canonical_json(entries))[:16]
