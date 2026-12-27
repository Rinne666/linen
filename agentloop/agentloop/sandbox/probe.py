"""Active isolation probe executed *inside* the sandbox.

Inspect-time attestation proves the container was created with the expected
configuration.  The probe additionally checks the runtime reality from inside:
non-root uid/gid, no default route / failed inet connect, read-only `/repo`,
read-only root filesystem, writable `/work` and `/tmp`, and no Docker socket
exposed.  It is intentionally harmless: it only touches its own workspace.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .docker import DockerSandboxRunner
from .policy import SandboxError, SandboxPolicy

SCHEMA_PROBE = "agentloop.sandbox-probe.v1"
PROBE_MARKER = "AGENTCORE_PROBE:"

PROBE_SCRIPT = r'''import errno
import json
import os
import socket

facts = {"uid": os.getuid(), "gid": os.getgid(), "hostname": socket.gethostname()}


def _can_write(path):
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("probe")
        return True
    except OSError:
        return False


def _cleanup(path):
    try:
        os.unlink(path)
    except OSError:
        pass


marker = ".agentcore_probe_%d" % os.getpid()
try:
    with open("/repo/sentinel.txt", "rb") as fh:
        fh.read(1)
    facts["repo_readable"] = True
except OSError:
    facts["repo_readable"] = False
facts["repo_writable"] = _can_write("/repo/" + marker)
facts["root_writable"] = _can_write("/etc/" + marker) or _can_write("/" + marker)
facts["work_writable"] = _can_write("/work/" + marker)
_cleanup("/work/" + marker)
facts["tmp_writable"] = _can_write("/tmp/" + marker)
_cleanup("/tmp/" + marker)
facts["docker_sock_absent"] = not (
    os.path.exists("/var/run/docker.sock") or os.path.exists("/run/docker.sock")
)

routes = []
try:
    with open("/proc/net/route", "r", encoding="utf-8") as fh:
        next(fh, None)
        for line in fh:
            cols = line.split()
            if len(cols) > 3:
                routes.append({"iface": cols[0], "destination": cols[1], "flags": cols[3]})
except OSError:
    pass
default_routes = [r for r in routes
                  if r["destination"] == "00000000" and (int(r["flags"], 16) & 0x1)]
facts["default_route_absent"] = len(default_routes) == 0
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(0.5)
try:
    rc = sock.connect_ex(("192.0.2.1", 9))
except OSError as exc:
    rc = exc.errno or -1
finally:
    sock.close()
facts["inet_connect_errno"] = int(rc)
facts["net_blocked"] = bool(facts["default_route_absent"] and rc != 0)
facts["cwd"] = os.getcwd()
print("AGENTCORE_PROBE:" + json.dumps(facts, sort_keys=True))
'''


def _parse_facts(text: str) -> tuple[dict[str, Any] | None, str | None]:
    for line in reversed(text.splitlines()):
        if line.startswith(PROBE_MARKER):
            try:
                data = json.loads(line[len(PROBE_MARKER):])
            except json.JSONDecodeError as exc:
                return None, f"probe JSON invalid: {exc}"
            if isinstance(data, dict):
                return data, None
            return None, "probe JSON is not an object"
    return None, "probe marker not found in stdout"


def evaluate_probe(facts: dict[str, Any], receipt: Any) -> dict[str, Any]:
    """Pure evaluation split out so the gate logic is unit-testable."""
    checks = {
        "non_root_uid": isinstance(facts.get("uid"), int) and facts.get("uid") != 0,
        "non_root_gid": isinstance(facts.get("gid"), int) and facts.get("gid") != 0,
        "network_blocked": facts.get("net_blocked") is True,
        "snapshot_readable": facts.get("repo_readable") is True,
        "snapshot_read_only": facts.get("repo_writable") is False,
        "root_read_only": facts.get("root_writable") is False,
        "work_writable": facts.get("work_writable") is True,
        "tmp_writable": facts.get("tmp_writable") is True,
        "docker_socket_absent": facts.get("docker_sock_absent") is True,
        "receipt_exit_zero": receipt.exit_code == 0,
        "not_timed_out": not receipt.timed_out,
        "attestation_verified": bool((receipt.attestation or {}).get("verified")),
        "cleanup_ok": (receipt.cleanup or {}).get("ok") is not False,
    }
    failed = sorted(name for name, ok in checks.items() if not ok)
    return {"ok": not failed, "checks": checks, "failed": failed}


def run_isolation_probe(
    *,
    policy: SandboxPolicy | None = None,
    docker_bin: str = "docker",
    runner: Any | None = None,
) -> dict[str, Any]:
    """Run the active probe once in a fresh throwaway container workspace."""
    policy = policy or SandboxPolicy()
    if runner is None:
        runner = DockerSandboxRunner(docker_bin=docker_bin, policy=policy)
    with tempfile.TemporaryDirectory(prefix="agentloop-probe-") as tmp:
        base = Path(tmp)
        snapshot = base / "snapshot"
        workspace = base / "workspace"
        snapshot.mkdir()
        workspace.mkdir()
        (snapshot / "sentinel.txt").write_text("agentloop sandbox probe\n", encoding="utf-8")
        os.chmod(snapshot / "sentinel.txt", 0o444)
        (workspace / "_agentloop_probe.py").write_text(PROBE_SCRIPT, encoding="utf-8")
        os.chmod(workspace / "_agentloop_probe.py", 0o644)
        os.chmod(workspace, 0o1777)
        try:
            receipt = runner.run(snapshot_dir=snapshot, workspace_dir=workspace,
                                 argv=["python3", "_agentloop_probe.py"], policy=policy)
        except SandboxError as exc:
            return {
                "schema_version": SCHEMA_PROBE,
                "ok": False,
                "checks": {},
                "failed": ["sandbox_error"],
                "error": {"type": type(exc).__name__, "message": str(exc)},
                "facts": {},
                "receipt": None,
            }
    facts, parse_error = _parse_facts(receipt.stdout_text or "")
    if facts is None:
        return {
            "schema_version": SCHEMA_PROBE,
            "ok": False,
            "checks": {},
            "failed": ["probe_output_missing"],
            "error": {"type": "ProbeParseError", "message": parse_error or "probe output missing"},
            "facts": {},
            "receipt": receipt.to_dict(),
            "runtime": receipt.runtime,
            "isolation_class": receipt.isolation_class,
        }
    evaluation = evaluate_probe(facts, receipt)
    return {
        "schema_version": SCHEMA_PROBE,
        "ok": evaluation["ok"],
        "checks": evaluation["checks"],
        "failed": evaluation["failed"],
        "facts": facts,
        "receipt": receipt.to_dict(),
        "runtime": receipt.runtime,
        "isolation_class": receipt.isolation_class,
        "isolation": receipt.isolation,
    }
