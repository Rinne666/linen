"""Hardened Docker sandbox backend with inspect-time attestation.

Lifecycle is deliberately split into create -> inspect/attest -> start -> poll
-> logs -> cleanup.  If attestation fails the container is removed without
ever being started.  There is no host fallback: missing Docker, image, or
runtime raises :class:`SandboxUnavailable`.
"""
from __future__ import annotations

# Ported from Cairn agentcore sandbox (2026-12-25); imports adapted to agentloop.

import json
import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from ._compat import sha256_hex, utcnow
from .policy import (
    SandboxAttestationError,
    SandboxError,
    SandboxPolicy,
    SandboxUnavailable,
    isolation_class_for,
    validate_labels,
)
from .receipt import SandboxReceipt

SCHEMA_ATTESTATION = "agentloop.sandbox-attestation.v1"
SCHEMA_DOCTOR = "agentloop.sandbox-doctor.v1"


def build_docker_command(
    policy: SandboxPolicy,
    *,
    docker_bin: str,
    snapshot_dir: Path,
    workspace_dir: Path,
    argv: list[str],
    container_name: str,
    labels: dict[str, str] | None = None,
) -> list[str]:
    """Build a ``docker create`` command; pure so every flag can be tested."""
    if not isinstance(container_name, str) or not container_name or any(
            ch in container_name for ch in ("\n", "\r", "\x00", ",", " ")):
        raise SandboxError("invalid container name")
    all_labels = {"agentloop.sandbox": "true", "agentloop.policy": policy.digest()[:16],
                  "agentloop.runtime": policy.runtime}
    all_labels.update(validate_labels(labels))
    cmd = [
        docker_bin, "create",
        "--name", container_name,
        f"--pull={policy.pull_policy}",
        f"--network={policy.network}",
        "--read-only",
        f"--user={policy.user}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--runtime={policy.runtime}",
        "--ipc=none",
        f"--pids-limit={policy.pids_limit}",
        f"--memory={policy.memory}",
        f"--cpus={policy.cpus}",
        "--ulimit", f"nofile={policy.nofile_limit}:{policy.nofile_limit}",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={policy.tmpfs_size}",
    ]
    if policy.seccomp_profile is not None:
        cmd += ["--security-opt", f"seccomp={policy.seccomp_profile}"]
    cmd += [
        "--mount", f"type=bind,source={snapshot_dir},target=/repo,readonly",
        "--mount", f"type=bind,source={workspace_dir},target=/work",
        "--workdir", "/work",
        "--hostname", "sandbox",
        "-e", "REPO_DIR=/repo",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "HOME=/tmp",
        "-e", "TMPDIR=/tmp",
        "-e", "PYTHONNOUSERSITE=1",
        "-e", "PYTHONUNBUFFERED=1",
        "--log-driver=json-file",
        "--log-opt", f"max-size={policy.log_max_bytes}",
        "--log-opt", "max-file=1",
    ]
    for key in sorted(all_labels):
        cmd += ["--label", f"{key}={all_labels[key]}"]
    cmd += ["--entrypoint", "", policy.image, *argv]
    return cmd


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _real(path: Any) -> str:
    try:
        return os.path.realpath(str(path))
    except OSError:
        return str(path)


def verify_attestation(
    doc: dict[str, Any],
    *,
    policy: SandboxPolicy,
    snapshot_dir: Path,
    workspace_dir: Path,
    expected_state: str | None = "created",
) -> dict[str, Any]:
    """Compare a ``docker inspect`` document with the requested policy."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, expected: Any, observed: Any) -> None:
        checks.append({"name": name, "ok": bool(ok), "expected": expected, "observed": observed})

    hc = doc.get("HostConfig") if isinstance(doc.get("HostConfig"), dict) else {}
    cfg = doc.get("Config") if isinstance(doc.get("Config"), dict) else {}
    state = doc.get("State") if isinstance(doc.get("State"), dict) else {}
    mounts = doc.get("Mounts") if isinstance(doc.get("Mounts"), list) else []

    add("runtime", hc.get("Runtime") == policy.runtime, policy.runtime, hc.get("Runtime"))
    add("network_mode", hc.get("NetworkMode") == "none", "none", hc.get("NetworkMode"))
    add("readonly_rootfs", hc.get("ReadonlyRootfs") is True, True, hc.get("ReadonlyRootfs"))
    add("privileged", hc.get("Privileged") is False, False, hc.get("Privileged"))
    add("user", cfg.get("User") == policy.user, policy.user, cfg.get("User"))

    cap_drop = hc.get("CapDrop") if isinstance(hc.get("CapDrop"), list) else []
    cap_add = hc.get("CapAdd") if isinstance(hc.get("CapAdd"), list) else []
    add("cap_drop_all", "ALL" in {str(c).upper() for c in cap_drop}, ["ALL"], cap_drop)
    add("cap_add_empty", not cap_add, [], cap_add)

    security_opt = [str(s) for s in (hc.get("SecurityOpt") or [])]
    lower = [s.lower() for s in security_opt]
    unconfined = [s for s in security_opt if "unconfined" in s.lower() or s.lower() == "label=disable"]
    add("no_unconfined_security_opts", not unconfined, [], unconfined)
    add("no_new_privileges", any(s in ("no-new-privileges", "no-new-privileges:true") for s in lower),
        "no-new-privileges", security_opt)
    if policy.seccomp_profile is not None:
        seccomp_ok = any(s.startswith("seccomp=") and "unconfined" not in s.lower() for s in security_opt)
        add("seccomp_profile_applied", seccomp_ok, "seccomp=<profile>", security_opt)
    add("pids_limit", _as_int(hc.get("PidsLimit")) == policy.pids_limit, policy.pids_limit,
        hc.get("PidsLimit"))
    add("memory", _as_int(hc.get("Memory")) == policy.memory_bytes, policy.memory_bytes,
        hc.get("Memory"))
    add("nano_cpus", _as_int(hc.get("NanoCpus")) == policy.nano_cpus, policy.nano_cpus,
        hc.get("NanoCpus"))

    tmpfs = hc.get("Tmpfs") if isinstance(hc.get("Tmpfs"), dict) else {}
    tmpfs_opts = {token.strip() for token in str(tmpfs.get("/tmp", "")).split(",") if token.strip()}
    required_tmpfs = {"rw", "noexec", "nosuid", "nodev", f"size={policy.tmpfs_size}"}
    add("tmpfs_hardened", required_tmpfs <= tmpfs_opts, sorted(required_tmpfs), str(tmpfs.get("/tmp")))

    ulimits = hc.get("Ulimits") if isinstance(hc.get("Ulimits"), list) else []
    nofile = next((u for u in ulimits if isinstance(u, dict) and u.get("Name") == "nofile"), None)
    add("ulimit_nofile", bool(nofile) and nofile.get("Soft") == policy.nofile_limit
        and nofile.get("Hard") == policy.nofile_limit,
        {"Soft": policy.nofile_limit, "Hard": policy.nofile_limit}, nofile)

    log_cfg = hc.get("LogConfig") if isinstance(hc.get("LogConfig"), dict) else {}
    log_opts = log_cfg.get("Config") if isinstance(log_cfg.get("Config"), dict) else {}
    add("log_driver_bounded", log_cfg.get("Type") == "json-file"
        and str(log_opts.get("max-size")) == str(policy.log_max_bytes)
        and str(log_opts.get("max-file")) == "1",
        {"Type": "json-file", "max-size": str(policy.log_max_bytes), "max-file": "1"},
        {"Type": log_cfg.get("Type"), "Config": log_opts})

    dests: dict[str, dict[str, Any]] = {}
    for mount in mounts:
        if isinstance(mount, dict) and isinstance(mount.get("Destination"), str):
            dests[mount["Destination"]] = mount
    repo_mount = dests.get("/repo")
    work_mount = dests.get("/work")
    repo_ok = bool(repo_mount) and repo_mount.get("Type") == "bind" and repo_mount.get("RW") is False \
        and _real(repo_mount.get("Source")) == _real(snapshot_dir.resolve())
    work_ok = bool(work_mount) and work_mount.get("Type") == "bind" and work_mount.get("RW") is True \
        and _real(work_mount.get("Source")) == _real(workspace_dir.resolve())
    add("snapshot_mount_readonly", repo_ok,
        {"destination": "/repo", "readonly": True, "source": str(snapshot_dir.resolve())},
        repo_mount)
    add("workspace_mount_rw", work_ok,
        {"destination": "/work", "readonly": False, "source": str(workspace_dir.resolve())},
        work_mount)
    extra_mounts = sorted(set(dests) - {"/repo", "/work"})
    add("no_extra_mounts", not extra_mounts, [], extra_mounts)
    docker_sock_mounted = any("docker.sock" in str(m.get("Source", "")) for m in mounts if isinstance(m, dict))
    add("no_docker_socket_mount", not docker_sock_mounted, False, docker_sock_mounted)

    add("devices_empty", not (hc.get("Devices") or []), [], hc.get("Devices"))
    add("port_bindings_empty", not (hc.get("PortBindings") or {}), {}, hc.get("PortBindings"))
    add("publish_all_ports_false", hc.get("PublishAllPorts") in (None, False), False,
        hc.get("PublishAllPorts"))
    add("pid_mode_private", not hc.get("PidMode"), "", hc.get("PidMode"))
    add("ipc_mode_private", hc.get("IpcMode") in ("", "private", "none", None), "private/none", hc.get("IpcMode"))
    add("uts_mode_private", not hc.get("UTSMode"), "", hc.get("UTSMode"))
    add("userns_mode_safe", hc.get("UsernsMode") in ("", None), "", hc.get("UsernsMode"))
    restart = hc.get("RestartPolicy") if isinstance(hc.get("RestartPolicy"), dict) else {}
    add("restart_policy_no", restart.get("Name") in ("", "no", None), "no", restart.get("Name"))
    add("auto_remove_false", hc.get("AutoRemove") in (None, False), False, hc.get("AutoRemove"))
    add("hostname_isolated", cfg.get("Hostname") == "sandbox", "sandbox", cfg.get("Hostname"))

    image_id = doc.get("Image")
    add("image_digest_present", isinstance(image_id, str) and image_id.startswith("sha256:")
        and len(image_id) == 71, "sha256:<64 hex>", image_id)
    if expected_state is not None:
        add("initial_state_created", state.get("Status") == expected_state and state.get("Running") is False,
            {"Status": expected_state, "Running": False},
            {"Status": state.get("Status"), "Running": state.get("Running")})

    failures = [f"{c['name']}: expected {c['expected']!r}, observed {c['observed']!r}"
                for c in checks if not c["ok"]]
    facts = {
        "container_name": str(doc.get("Name", "")).lstrip("/") or None,
        "image_id": image_id,
        "runtime": hc.get("Runtime"),
        "isolation_class": isolation_class_for(str(hc.get("Runtime") or "")),
        "network_mode": hc.get("NetworkMode"),
        "readonly_rootfs": hc.get("ReadonlyRootfs"),
        "privileged": hc.get("Privileged"),
        "user": cfg.get("User"),
        "cap_drop": cap_drop,
        "cap_add": cap_add,
        "security_opt": security_opt,
        "no_new_privileges": any(s in ("no-new-privileges", "no-new-privileges:true") for s in lower),
        "seccomp": "unconfined" if unconfined else (
            "custom-profile" if policy.seccomp_profile is not None else "engine-builtin-default"),
        "pids_limit": hc.get("PidsLimit"),
        "memory": hc.get("Memory"),
        "nano_cpus": hc.get("NanoCpus"),
        "tmpfs": dict(tmpfs),
        "mounts": [
            {"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"),
             "rw": m.get("RW")}
            for m in mounts if isinstance(m, dict)
        ],
        "log_driver": log_cfg.get("Type"),
        "state": state.get("Status"),
    }
    return {
        "schema_version": SCHEMA_ATTESTATION,
        "verified": not failures,
        "failures": failures,
        "checks": checks,
        "facts": facts,
    }


class DockerSandboxRunner:
    name = "docker"
    isolation = "docker:runc:network=none,ro-snapshot,ro-root,drop-all,nonroot"

    def __init__(self, *, docker_bin: str = "docker", policy: SandboxPolicy | None = None):
        self.docker_bin = docker_bin
        self.policy = policy or SandboxPolicy()
        self.isolation = (f"docker:{self.policy.runtime}:network=none,"
                          "ro-snapshot,ro-root,drop-all,nonroot")

    # -------------------------------------------------------------- low level
    def _exec(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run([self.docker_bin, *args], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout, check=False)
        except OSError as exc:
            raise SandboxUnavailable(f"cannot execute {self.docker_bin!r}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"docker {args[0] if args else ''} timed out after {timeout}s") from exc

    @staticmethod
    def _err(proc: subprocess.CompletedProcess[bytes], limit: int = 500) -> str:
        return proc.stderr.decode("utf-8", "replace").strip()[:limit]

    def _inspect(self, name: str) -> dict[str, Any]:
        proc = self._exec(["inspect", name], timeout=15)
        if proc.returncode != 0:
            raise SandboxError(f"docker inspect failed for {name}: {self._err(proc)}")
        try:
            data = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SandboxError(f"docker inspect returned invalid JSON: {exc}") from exc
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise SandboxError("docker inspect returned no container object")
        return data[0]

    def _cleanup(self, name: str) -> dict[str, Any]:
        result: dict[str, Any] = {"attempted": True, "ok": False, "method": "docker rm -f", "errors": []}
        try:
            proc = self._exec(["rm", "-f", name], timeout=20)
        except SandboxError as exc:
            result["errors"].append(str(exc))
            return result
        err = self._err(proc)
        if proc.returncode == 0 or "no such container" in err.lower():
            result["ok"] = True
        else:
            result["errors"].append(f"docker rm -f exited {proc.returncode}: {err}")
        return result

    def available(self) -> bool:
        try:
            proc = self._exec(["info", "--format", "{{.ServerVersion}}"], timeout=5)
        except SandboxError:
            return False
        return proc.returncode == 0

    def runtimes(self) -> set[str] | None:
        try:
            proc = self._exec(["info", "--format", "{{json .Runtimes}}"], timeout=10)
        except SandboxError:
            return None
        if proc.returncode != 0:
            return None
        try:
            data = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return set(data) if isinstance(data, dict) else None

    # -------------------------------------------------------------------- run
    def run(self, *, snapshot_dir: Path, workspace_dir: Path, argv: list[str],
            policy: SandboxPolicy | None = None) -> SandboxReceipt:
        policy = policy or self.policy
        policy.verify_seccomp_profile()
        command = policy.validate_command(argv)
        snapshot = Path(snapshot_dir).resolve()
        workspace = Path(workspace_dir).resolve()
        if not snapshot.is_dir():
            raise SandboxError(f"snapshot directory missing: {snapshot}")
        for label, value in (("snapshot", str(snapshot)), ("workspace", str(workspace))):
            if any(ch in value for ch in (",", "\n", "\r")):
                raise SandboxError(f"{label} path contains characters unsafe for docker --mount")
        try:
            workspace.mkdir(parents=True, exist_ok=True)
            os.chmod(workspace, 0o1777)
        except OSError as exc:
            raise SandboxError(f"cannot prepare sandbox workspace: {exc}") from exc
        if workspace == snapshot or snapshot in workspace.parents or workspace in snapshot.parents:
            raise SandboxError("sandbox workspace and snapshot must not overlap")
        if not self.available():
            raise SandboxUnavailable(
                f"docker daemon is not reachable via {self.docker_bin!r} (no host fallback)")
        if policy.runtime != "runc":
            registered = self.runtimes()
            if registered is not None and policy.runtime not in registered:
                raise SandboxUnavailable(
                    f"docker runtime {policy.runtime!r} is not registered "
                    f"(available: {', '.join(sorted(registered)) or 'none'})")

        name = f"agentloop-sbx-{uuid.uuid4().hex[:12]}"
        create_cmd = build_docker_command(policy, docker_bin=self.docker_bin, snapshot_dir=snapshot,
                                          workspace_dir=workspace, argv=command, container_name=name)
        started_mono = time.monotonic()
        started_at = utcnow()
        timed_out = False
        created = False
        inspect_doc: dict[str, Any] | None = None
        attestation: dict[str, Any] = {}
        cleanup: dict[str, Any] = {"attempted": False, "ok": None, "method": "docker rm -f", "errors": []}
        exit_code: int | None = None
        oom_killed = False
        stdout_b = b""
        stderr_b = b""
        log_fetch_ok = False
        try:
            try:
                create_proc = self._exec(["create", *create_cmd[2:]], timeout=25)
            except SandboxUnavailable:
                raise
            if create_proc.returncode != 0:
                err = self._err(create_proc, 600)
                low = err.lower()
                if "no such image" in low or "unable to find image" in low or "pull access denied" in low:
                    raise SandboxUnavailable(
                        f"image {policy.image!r} is not available locally and pull_policy='never': {err}")
                if "unknown or invalid runtime" in low or ("runtime" in low and "not found" in low):
                    raise SandboxUnavailable(f"docker runtime {policy.runtime!r} unavailable: {err}")
                raise SandboxError(f"docker create failed (exit {create_proc.returncode}): {err}")
            created = True
            inspect_doc = self._inspect(name)
            attestation = verify_attestation(inspect_doc, policy=policy, snapshot_dir=snapshot,
                                             workspace_dir=workspace, expected_state="created")
            if not attestation["verified"]:
                raise SandboxAttestationError(
                    "sandbox attestation failed: " + "; ".join(attestation["failures"])[:1200])
            start_proc = self._exec(["start", name], timeout=25)
            if start_proc.returncode != 0:
                raise SandboxError(
                    f"docker start failed (exit {start_proc.returncode}): {self._err(start_proc)}")

            deadline = time.monotonic() + policy.timeout_seconds
            while True:
                doc = self._inspect(name)
                state = doc.get("State") if isinstance(doc.get("State"), dict) else {}
                if state.get("Running") is not True:
                    exit_code = state.get("ExitCode") if isinstance(state.get("ExitCode"), int) else None
                    oom_killed = bool(state.get("OOMKilled"))
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    try:
                        self._exec(["kill", name], timeout=10)
                    except SandboxError:
                        pass
                    kill_deadline = time.monotonic() + 5
                    while time.monotonic() < kill_deadline:
                        try:
                            killed_doc = self._inspect(name)
                        except SandboxError:
                            break
                        state = killed_doc.get("State") if isinstance(killed_doc.get("State"), dict) else {}
                        if state.get("Running") is not True:
                            exit_code = state.get("ExitCode") if isinstance(state.get("ExitCode"), int) else None
                            oom_killed = bool(state.get("OOMKilled"))
                            break
                        time.sleep(0.05)
                    break
                time.sleep(min(0.05, remaining))

            log_proc = self._exec(["logs", name], timeout=30)
            if log_proc.returncode != 0:
                raise SandboxError(f"docker logs failed (exit {log_proc.returncode}): {self._err(log_proc)}")
            stdout_b, stderr_b = log_proc.stdout, log_proc.stderr
            log_fetch_ok = True
        finally:
            if created:
                cleanup = self._cleanup(name)

        duration_ms = int((time.monotonic() - started_mono) * 1000)
        cap = policy.output_cap_bytes
        truncated = len(stdout_b) > cap or len(stderr_b) > cap
        stdout_capped = stdout_b[:cap]
        stderr_capped = stderr_b[:cap]
        stdout_text = stdout_capped.decode("utf-8", "replace")
        stderr_text = stderr_capped.decode("utf-8", "replace")
        runtime = str((inspect_doc or {}).get("HostConfig", {}).get("Runtime") or policy.runtime)
        isolation = f"docker:{runtime}:network=none,ro-snapshot,ro-root,drop-all,nonroot"
        return SandboxReceipt(
            exit_code=exit_code,
            stdout_preview=stdout_text[:4000],
            stderr_preview=stderr_text[:2000],
            stdout_sha256=sha256_hex(stdout_capped),
            stderr_sha256=sha256_hex(stderr_capped),
            stdout_bytes=len(stdout_capped),
            stderr_bytes=len(stderr_capped),
            timed_out=timed_out,
            duration_ms=duration_ms,
            policy_digest=policy.digest(),
            image=policy.image,
            isolation=isolation,
            truncated=truncated,
            extra={
                "log_fetch_ok": log_fetch_ok,
                "captured_stdout_bytes_before_cap": len(stdout_b),
                "captured_stderr_bytes_before_cap": len(stderr_b),
            },
            stdout_text=stdout_text,
            stdout_data=stdout_capped,
            stderr_data=stderr_capped,
            backend="docker",
            runtime=runtime,
            isolation_class=isolation_class_for(runtime),
            image_id=(inspect_doc or {}).get("Image"),
            container_name=name,
            command=tuple(command),
            attestation=attestation,
            cleanup=cleanup,
            oom_killed=oom_killed,
            started_at=started_at,
            finished_at=utcnow(),
        )


def doctor(policy: SandboxPolicy | None = None, *, docker_bin: str = "docker") -> dict[str, Any]:
    """Check daemon, runtime and local image without executing any workload."""
    policy = policy or SandboxPolicy()
    report: dict[str, Any] = {
        "schema_version": SCHEMA_DOCTOR,
        "backend": "docker",
        "docker_bin": docker_bin,
        "policy": {
            "digest": policy.digest(),
            "image": policy.image,
            "runtime": policy.runtime,
            "isolation_class": policy.isolation_class,
            "network": policy.network,
            "user": policy.user,
            "read_only_root": policy.read_only_root,
            "pull_policy": policy.pull_policy,
            "seccomp": "custom-profile" if policy.seccomp_profile else "engine-builtin-default",
        },
        "docker": {"available": False, "server_version": None, "runtimes": []},
        "image": {"ref": policy.image, "present": False, "id": None, "repo_tags": []},
        "checks": {"daemon": False, "runtime_available": False, "image_present": False},
        "ready": False,
        "reasons": [],
    }
    reasons: list[str] = []

    def failed(reason: str) -> dict[str, Any]:
        reasons.append(reason)
        report["reasons"] = reasons
        return report

    try:
        proc = subprocess.run([docker_bin, "info", "--format", "{{json .}}"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return failed(f"docker daemon unavailable: {exc}")
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()[:300]
        return failed(f"docker daemon unavailable: {err or 'docker info failed'}")
    try:
        info = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return failed(f"docker info returned invalid JSON: {exc}")
    if not isinstance(info, dict):
        return failed("docker info returned unexpected data")
    runtimes = info.get("Runtimes") if isinstance(info.get("Runtimes"), dict) else {}
    runtime_names = sorted(runtimes)
    report["docker"] = {
        "available": True,
        "server_version": info.get("ServerVersion"),
        "runtimes": runtime_names,
        "security_options": info.get("SecurityOptions"),
        "driver": info.get("Driver"),
    }
    report["checks"]["daemon"] = True
    report["checks"]["runtime_available"] = policy.runtime in runtime_names
    if not report["checks"]["runtime_available"]:
        reasons.append(f"runtime {policy.runtime!r} is not registered (available: {', '.join(runtime_names) or 'none'})")

    try:
        img_proc = subprocess.run([docker_bin, "image", "inspect", policy.image], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        img_proc = None
        reasons.append(f"image probe failed: {exc}")
    if img_proc is not None and img_proc.returncode == 0:
        try:
            img_data = json.loads(img_proc.stdout.decode("utf-8"))
            if isinstance(img_data, list) and img_data and isinstance(img_data[0], dict):
                img = img_data[0]
                report["image"] = {
                    "ref": policy.image, "present": True, "id": img.get("Id"),
                    "repo_tags": list(img.get("RepoTags") or []),
                    "architecture": img.get("Architecture"), "os": img.get("Os"),
                    "size": img.get("Size"),
                }
                report["checks"]["image_present"] = True
        except (UnicodeDecodeError, json.JSONDecodeError):
            reasons.append("docker image inspect returned invalid JSON")
    if not report["checks"]["image_present"]:
        reasons.append(f"image {policy.image!r} is not present locally; pulling is disabled (pull_policy='never')")
    report["ready"] = all(report["checks"].values())
    report["reasons"] = reasons
    return report
