"""Plugin bundles for Cairn: plugin.json + optional skills/ + optional mcp.json.

Distribution unit (mirrors Claude Code / Codex plugin conventions in miniature):

    plugins/<name>/
      plugin.json      {"name": "<name>", "version": "...", "description": "..."}
      skills/<skill>/SKILL.md
      mcp.json         same schema as mcp_servers.json  ({"servers": {...}})

Trust is content-addressed: ``trust(name)`` records the SHA-256 over plugin.json,
mcp.json and every file under skills/ in <runs_root>/_settings/plugins.json (0600).
An untrusted, modified (hash mismatch) or invalid plugin contributes **no**
components at all — not even its prose skills — until the operator re-trusts it.
Plugin MCP servers are renamed ``plugin-<plugin>-<server>``; plugin skills are
exposed as ``<plugin>:<skill>``.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any

from .capabilities import valid_skill_name
from .mcp_client import McpConfigError, McpServerSpec, display_spec, parse_mcp_servers

PLUGIN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
MAX_PLUGIN_FILES = 500
MAX_PLUGIN_FILE_BYTES = 2 * 1024 * 1024


class PluginHashMismatch(ValueError):
    """Raised when a trust approval names a hash that no longer matches the plugin content."""

    def __init__(self, actual: str):
        super().__init__("plugin content hash mismatch; review the plugin again before trusting")
        self.actual = actual


def default_plugins_root() -> Path:
    env = str(os.environ.get("AGENTLOOP_PLUGINS_DIR") or "").strip()
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "plugins"


def default_trust_path(runs_root: str | Path | None = None) -> Path:
    base = Path(runs_root) if runs_root is not None else Path(__file__).resolve().parent.parent / ".runs"
    return base / "_settings" / "plugins.json"


def _walk_component_files(base: Path) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    if not base.is_dir() or base.is_symlink():
        return out
    for cur, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(cur) / d).is_symlink())
        for fn in sorted(files):
            p = Path(cur) / fn
            if p.is_symlink():
                continue
            data = p.read_bytes()
            if len(data) > MAX_PLUGIN_FILE_BYTES:
                raise ValueError(f"plugin file too large: {p.relative_to(base).as_posix()}")
            out.append((p.relative_to(base).as_posix(), data))
            if len(out) > MAX_PLUGIN_FILES:
                raise ValueError(f"plugin has too many files (max {MAX_PLUGIN_FILES})")
    return out


class PluginManager:
    def __init__(self, root: str | Path | None = None, trust_path: str | Path | None = None,
                 runs_root: str | Path | None = None):
        self.root = Path(root) if root is not None else default_plugins_root()
        self.trust_path = Path(trust_path) if trust_path is not None else default_trust_path(runs_root)

    # ------------------------------------------------------------ trust store

    def _read_trust(self) -> dict:
        p = self.trust_path
        if not p.is_file():
            return {"plugins": {}}
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"plugins": {}}
        if not isinstance(data, dict) or not isinstance(data.get("plugins"), dict):
            return {"plugins": {}}
        return data

    def _write_trust(self, data: dict) -> None:
        p = self.trust_path
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(p.parent, 0o700)
        except OSError:
            pass
        tmp = p.with_name(p.name + f".tmp{os.getpid()}")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, p)

    # ------------------------------------------------------------ scanning

    def _plugin_dir(self, name: str, must_exist: bool = True) -> Path:
        if not isinstance(name, str) or not PLUGIN_NAME_RE.match(name):
            raise ValueError("invalid plugin name")
        d = self.root / name
        if d.is_symlink():
            raise ValueError("plugin directory must not be a symlink")
        if must_exist and not d.is_dir():
            raise FileNotFoundError(f"plugin not found: {name}")
        return d

    def _inspect(self, name: str, trusted: dict) -> dict:
        d = self._plugin_dir(name)
        entry: dict[str, Any] = {
            "name": name, "state": "invalid", "sha256": "", "version": "", "description": "",
            "skills": [], "mcp_servers": [], "error": None,
        }
        manifest_path = d / "plugin.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            entry["error"] = "missing plugin.json"
            return entry
        try:
            manifest_bytes = manifest_path.read_bytes()
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            entry["error"] = f"invalid plugin.json: {exc}"
            return entry
        if not isinstance(manifest, dict) or manifest.get("name") != name:
            entry["error"] = "plugin.json name must match directory name"
            return entry
        entry["version"] = str(manifest.get("version") or "")
        entry["description"] = " ".join(str(manifest.get("description") or "").split())[:300]
        entry["_files"] = []
        mcp_path = d / "mcp.json"
        mcp_bytes: bytes | None = None
        specs: list[McpServerSpec] = []
        if mcp_path.exists() or mcp_path.is_symlink():
            if mcp_path.is_symlink() or not mcp_path.is_file():
                entry["error"] = "mcp.json must be a regular file"
                return entry
            try:
                mcp_bytes = mcp_path.read_bytes()
                specs = parse_mcp_servers(json.loads(mcp_bytes.decode("utf-8")))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, McpConfigError) as exc:
                entry["error"] = f"invalid mcp.json: {exc}"
                return entry
        try:
            skill_files = _walk_component_files(d / "skills")
        except (OSError, ValueError) as exc:
            entry["error"] = str(exc)
            return entry
        h = hashlib.sha256()
        h.update(b"manifest\x00")
        h.update(manifest_bytes)
        h.update(b"\x00mcp\x00")
        h.update(mcp_bytes or b"")
        for rel, data in skill_files:
            h.update(b"\x00file\x00")
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            h.update(data)
        sha = h.hexdigest()
        entry["sha256"] = sha
        entry["_files"] = [{"path": rel, "bytes": len(data)} for rel, data in skill_files]
        entry["_parsed_specs"] = list(specs)
        expect = trusted.get(name)
        if not isinstance(expect, dict) or not expect.get("sha256"):
            entry["state"] = "untrusted"
            entry["error"] = "not trusted: run `python -m agentloop plugins trust " + name + "`"
            return entry
        if expect.get("sha256") != sha:
            entry["state"] = "changed"
            entry["error"] = "content changed since trust was granted; review and re-trust"
            return entry
        entry["state"] = "trusted"
        skills_dir = d / "skills"
        if skills_dir.is_dir() and not skills_dir.is_symlink():
            for sub in sorted(skills_dir.iterdir(), key=lambda p: p.name):
                if sub.is_symlink() or not sub.is_dir() or not valid_skill_name(sub.name):
                    continue
                if not (sub / "SKILL.md").is_file() or (sub / "SKILL.md").is_symlink():
                    continue
                entry["skills"].append(f"{name}:{sub.name}")
        seen: set[str] = set()
        for spec in specs:
            pname = f"plugin-{name}-{spec.name}"
            if pname in seen:
                continue
            seen.add(pname)
            entry["mcp_servers"].append(pname)
            entry["_mcp_specs"] = entry.get("_mcp_specs", []) + [
                replace(spec, name=pname, trust=spec.trust, source=f"plugin:{name}")
            ]
        return entry

    def scan(self) -> dict:
        """Return {'plugins': [...], 'skill_entries': [...], 'mcp_specs': [...], 'errors': [...]}."""
        trusted = self._read_trust().get("plugins", {})
        plugins: list[dict] = []
        skill_entries: list[dict] = []
        mcp_specs: list[McpServerSpec] = []
        if self.root.is_dir() and not self.root.is_symlink():
            for entry in sorted(self.root.iterdir(), key=lambda p: p.name):
                if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir():
                    continue
                if not PLUGIN_NAME_RE.match(entry.name):
                    continue
                info = self._inspect(entry.name, trusted)
                specs = info.pop("_mcp_specs", []) or []
                info.pop("_parsed_specs", None)
                info.pop("_files", None)
                plugins.append(info)
                if info["state"] != "trusted":
                    continue
                for skill_name in info["skills"]:
                    _, skill = skill_name.split(":", 1)
                    skill_entries.append({
                        "name": skill_name, "dir": entry / "skills" / skill, "source": f"plugin:{entry.name}",
                    })
                mcp_specs.extend(specs)
        return {"plugins": plugins, "skill_entries": skill_entries, "mcp_specs": mcp_specs}

    # ------------------------------------------------------------ review + trust

    def detail(self, name: str) -> dict:
        """Read-only review view of one plugin (manifest, files, parsed mcp.json) for informed trust."""
        d = self._plugin_dir(name)
        if not d.is_dir():
            raise FileNotFoundError(f"plugin not found: {name}")
        trusted = self._read_trust().get("plugins", {})
        info = self._inspect(name, trusted)
        trust_entry = trusted.get(name) if isinstance(trusted.get(name), dict) else None
        parsed = info.get("_parsed_specs") or []
        out = {
            "name": name,
            "state": info["state"],
            "error": info.get("error"),
            "version": info.get("version") or "",
            "description": info.get("description") or "",
            "sha256": info.get("sha256") or "",
            "trusted_sha256": (trust_entry or {}).get("sha256"),
            "verified_at": (trust_entry or {}).get("trusted_at"),
            "skills": list(info.get("skills") or []),
            "mcp_servers": list(info.get("mcp_servers") or []),
            "files": [{"path": "skills/" + f["path"], "bytes": f["bytes"]} for f in (info.get("_files") or [])],
            "mcp": [
                dict(display_spec(spec), name=f"plugin-{name}-{spec.name}", source=f"plugin:{name}")
                for spec in parsed
            ],
        }
        return out

    def trust(self, name: str, expected_sha: str | None = None) -> dict:
        d = self._plugin_dir(name)
        if not (d / "plugin.json").is_file():
            raise FileNotFoundError(f"plugin.json not found for {name}")
        info = self._inspect(name, {})  # state will be 'untrusted' when valid, 'invalid' otherwise
        if info["state"] == "invalid":
            raise ValueError(info.get("error") or "invalid plugin")
        expected = (expected_sha or "").strip().lower()
        if expected and expected != info["sha256"]:
            raise PluginHashMismatch(info["sha256"])
        data = self._read_trust()
        data.setdefault("plugins", {})[name] = {"sha256": info["sha256"], "trusted_at": time.time()}
        self._write_trust(data)
        return {"name": name, "sha256": info["sha256"], "version": info["version"]}

    def untrust(self, name: str) -> bool:
        if not isinstance(name, str) or not PLUGIN_NAME_RE.match(name):
            raise ValueError("invalid plugin name")
        data = self._read_trust()
        existed = name in data.get("plugins", {})
        if existed:
            del data["plugins"][name]
            self._write_trust(data)
        return existed
