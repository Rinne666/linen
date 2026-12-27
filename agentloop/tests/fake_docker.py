#!/usr/bin/env python3
"""Fake Docker CLI used only by the unit tests.

It models the create -> inspect -> start -> poll -> logs -> rm lifecycle with
real inspect-shaped JSON so the hardened runner and its attestation can be
tested without a daemon.  Never used by production code (no host fallback).
"""
from __future__ import annotations

import json
import os
import sys
from decimal import Decimal
from pathlib import Path

STATE_DIR = Path(os.environ["FAKE_DOCKER_STATE"])
STATE_FILE = STATE_DIR / "state.json"
CALLS_FILE = STATE_DIR / "calls.jsonl"
RUNTIMES = {r: {"path": r} for r in os.environ.get("FAKE_DOCKER_RUNTIMES", "runc,runsc").split(",") if r}


def env_flag(name: str) -> bool:
    return os.environ.get(name) == "1"


def record(args: list[str]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with CALLS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(args) + "\n")


def load() -> dict:
    if not STATE_FILE.exists():
        return {}
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def parse_create(args: list[str]) -> dict:
    opts: dict = {"mounts": [], "log_opts": {}, "labels": {}, "env": {}, "security_opts": []}
    i = 0
    positionals: list[str] = []
    while i < len(args):
        arg = args[i]
        if arg == "--":
            positionals.extend(args[i + 1:])
            break
        if arg.startswith("--"):
            if "=" in arg:
                key, value = arg[2:].split("=", 1)
            else:
                key = arg[2:]
                if key in {"read-only"}:
                    opts[key] = True
                    i += 1
                    continue
                if i + 1 >= len(args):
                    opts[key] = True
                    i += 1
                    continue
                value = args[i + 1]
                i += 1
            if key == "mount":
                opts["mounts"].append(value)
            elif key == "log-opt":
                k, _, v = value.partition("=")
                opts["log_opts"][k] = v
            elif key == "label":
                k, _, v = value.partition("=")
                opts["labels"][k] = v
            elif key in ("security-opt",):
                opts["security_opts"].append(value)
            elif key in ("env", "e"):
                k, _, v = value.partition("=")
                opts["env"][k] = v
            elif key in ("-e",):
                k, _, v = value.partition("=")
                opts["env"][k] = v
            else:
                opts[key] = value
        elif arg.startswith("-") and len(arg) == 2:
            key = arg[1:]
            value = args[i + 1]
            i += 1
            opts[key] = value
        else:
            positionals.extend(args[i:])
            break
        i += 1
    opts["positionals"] = positionals
    return opts


def create_doc(name: str, state: dict) -> dict:
    cfg = state["create"]
    mounts = []
    for raw in cfg["mounts"]:
        parts = dict(p.split("=", 1) if "=" in p else (p, True) for p in raw.split(","))
        mounts.append({
            "Type": parts.get("type", "bind"),
            "Source": parts.get("source"),
            "Destination": parts.get("target"),
            "RW": "readonly" not in parts and not parts.get("readonly"),
        })
    if env_flag("FAKE_DOCKER_EXTRA_MOUNT"):
        mounts.append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True})
    tmpfs = {}
    if "tmpfs" in cfg:
        dest, _, value = str(cfg["tmpfs"]).partition(":")
        tmpfs[dest] = value
    ulimits = []
    if "ulimit" in cfg:
        spec = str(cfg["ulimit"])
        name, _, values = spec.partition("=")
        soft, _, hard = values.partition(":")
        ulimits.append({"Name": name, "Soft": int(soft), "Hard": int(hard)})
    security_opt = list(cfg["security_opts"])
    if env_flag("FAKE_DOCKER_UNCONFINED"):
        security_opt.append("seccomp=unconfined")
    cpus = Decimal(str(cfg.get("cpus", "1.0")))
    hc = {
        "Runtime": os.environ.get("FAKE_DOCKER_OBSERVED_RUNTIME", cfg.get("runtime")),
        "NetworkMode": os.environ.get("FAKE_DOCKER_NETWORK_MODE", cfg.get("network", "none")),
        "ReadonlyRootfs": False if env_flag("FAKE_DOCKER_WRITABLE_ROOT") else "read-only" in cfg,
        "Privileged": env_flag("FAKE_DOCKER_PRIVILEGED"),
        "PidsLimit": cfg.get("pids-limit") and int(cfg["pids-limit"]),
        "Memory": _memory_bytes(cfg.get("memory", "")),
        "NanoCpus": int(cpus * Decimal(1_000_000_000)),
        "CapDrop": ["ALL"] if "cap-drop" in cfg else [],
        "CapAdd": ["SYS_ADMIN"] if env_flag("FAKE_DOCKER_CAP_ADD") else None,
        "SecurityOpt": security_opt,
        "Tmpfs": tmpfs,
        "Ulimits": ulimits,
        "LogConfig": {"Type": cfg.get("log-driver"), "Config": dict(cfg.get("log_opts") or {})},
        "Devices": [],
        "PortBindings": {},
        "PublishAllPorts": False,
        "PidMode": "",
        "IpcMode": "private",
        "UTSMode": "",
        "UsernsMode": "",
        "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
        "AutoRemove": False,
    }
    cfg_doc = {
        "User": cfg.get("user"),
        "Hostname": cfg.get("hostname"),
        "Image": cfg.get("image"),
        "Entrypoint": None,
        "Cmd": cfg.get("argv"),
        "Env": [f"{k}={v}" for k, v in cfg.get("env", {}).items()],
    }
    s = state["state"]
    state_doc = {
        "Status": s["status"],
        "Running": s["running"],
        "ExitCode": s.get("exit_code", 0),
        "OOMKilled": bool(s.get("oom_killed")),
        "Error": "",
    }
    return {
        "Name": "/" + name,
        "Image": "sha256:" + "a" * 64,
        "Config": cfg_doc,
        "HostConfig": hc,
        "Mounts": mounts,
        "State": state_doc,
    }


def _memory_bytes(spec: str) -> int:
    if not spec:
        return 0
    unit = spec[-1].lower()
    if unit in "bkmg":
        return int(spec[:-1]) * {"b": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[unit]
    return int(spec)


def main(argv: list[str]) -> int:
    record(argv)
    if not argv:
        return 1
    cmd = argv[0]
    args = argv[1:]
    if cmd == "info":
        if env_flag("FAKE_DOCKER_UNAVAILABLE"):
            print("Cannot connect to the Docker daemon", file=sys.stderr)
            return 1
        fmt = args[args.index("--format") + 1] if "--format" in args else ""
        if fmt == "{{.ServerVersion}}":
            print("29.6.2")
            return 0
        payload = {"ServerVersion": "29.6.2", "Runtimes": RUNTIMES, "SecurityOptions": ["name=seccomp,profile=builtin"], "Driver": "overlayfs"}
        if "Runtimes" in fmt:
            print(json.dumps(RUNTIMES))
        else:
            print(json.dumps(payload))
        return 0
    if cmd == "image" and args[:1] == ["inspect"]:
        if os.environ.get("FAKE_DOCKER_IMAGE_PRESENT", "1") == "0":
            print("Error response from daemon: No such image: " + (args[1] if len(args) > 1 else ""), file=sys.stderr)
            return 1
        print(json.dumps([{"Id": "sha256:" + "b" * 64, "RepoTags": [args[1] if len(args) > 1 else ""], "Architecture": "amd64", "Os": "linux", "Size": 123}]))
        return 0
    if cmd == "create":
        mode = os.environ.get("FAKE_DOCKER_CREATE_FAIL")
        if mode == "missing_image":
            print("docker: Error response from daemon: No such image: python:missing.", file=sys.stderr)
            return 125
        if mode == "bad_runtime":
            print("docker: Error response from daemon: unknown or invalid runtime name: runsc.", file=sys.stderr)
            return 125
        if mode == "generic":
            print("docker: Error response from daemon: cannot create.", file=sys.stderr)
            return 125
        parsed = parse_create(args)
        name = parsed.get("name")
        state = load()
        state[name] = {
            "create": parsed,
            "state": {"status": "created", "running": False, "exit_code": 0},
            "started": False,
            "killed": False,
            "polls_remaining": 0,
            "output": os.environ.get("FAKE_DOCKER_STDOUT", ""),
            "stdout_repeat": int(os.environ.get("FAKE_DOCKER_STDOUT_REPEAT", "1")),
            "stderr": os.environ.get("FAKE_DOCKER_STDERR", ""),
        }
        save(state)
        print(name)
        return 0
    if cmd == "start":
        name = args[0]
        state = load()
        if name not in state:
            print(f"Error response from daemon: No such container: {name}", file=sys.stderr)
            return 1
        if env_flag("FAKE_DOCKER_START_FAIL"):
            print("Error response from daemon: start refused", file=sys.stderr)
            return 1
        state[name]["started"] = True
        state[name]["state"] = {"status": "running", "running": True, "exit_code": 0}
        state[name]["polls_remaining"] = int(os.environ.get("FAKE_DOCKER_RUNNING_POLLS", "0"))
        save(state)
        print(name)
        return 0
    if cmd == "inspect":
        name = args[0]
        state = load()
        if name not in state:
            print(f"Error: No such object: {name}", file=sys.stderr)
            return 1
        st = state[name]["state"]
        if state[name]["started"] and st["status"] == "running":
            if state[name].get("killed"):
                st.update({"status": "exited", "running": False, "exit_code": 137})
            elif env_flag("FAKE_DOCKER_SLEEP"):
                pass
            elif state[name]["polls_remaining"] > 0:
                state[name]["polls_remaining"] -= 1
                save(state)
            else:
                st.update({"status": "exited", "running": False,
                           "exit_code": -1 if env_flag("FAKE_DOCKER_EXIT_NONE") else int(os.environ.get("FAKE_DOCKER_EXIT_CODE", "0")),
                           "oom_killed": env_flag("FAKE_DOCKER_OOM")})
                save(state)
        print(json.dumps([create_doc(name, state[name])]))
        return 0
    if cmd == "kill":
        name = args[0]
        state = load()
        if name not in state:
            print(f"Error response from daemon: No such container: {name}", file=sys.stderr)
            return 1
        state[name]["killed"] = True
        state[name]["state"] = {"status": "exited", "running": False, "exit_code": 137}
        save(state)
        print(name)
        return 0
    if cmd == "logs":
        name = args[0]
        state = load()
        if name not in state:
            print(f"Error response from daemon: No such container: {name}", file=sys.stderr)
            return 1
        if env_flag("FAKE_DOCKER_LOGS_FAIL"):
            print("Error response from daemon: logs unavailable", file=sys.stderr)
            return 1
        entry = state[name]
        sys.stdout.write(entry["output"] * int(entry.get("stdout_repeat", 1)))
        sys.stderr.write(entry.get("stderr", ""))
        return 0
    if cmd == "rm":
        name = args[-1]
        if env_flag("FAKE_DOCKER_RM_FAIL"):
            print("Error response from daemon: rm forced failure", file=sys.stderr)
            return 1
        state = load()
        if name not in state:
            print(f"Error response from daemon: No such container: {name}", file=sys.stderr)
            return 1
        if "-f" not in args and state[name]["state"]["running"]:
            print("Error response from daemon: cannot remove a running container", file=sys.stderr)
            return 1
        del state[name]
        save(state)
        print(name)
        return 0
    print(f"fake-docker: unsupported command {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
