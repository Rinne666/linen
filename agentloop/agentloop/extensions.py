"""Extension composition: project skills + trusted plugin skills + MCP servers + console overlay.

Two entry points for reading:

- ``ExtensionRuntime`` — per-run object owned by ``AgentLoopRunner``; connects
  configured MCP servers (bounded by per-server startup timeouts) and exposes
  skill/MCP tools to the loop.
- ``extension_overview`` — stateless, process-free view for the console
  (``GET /api/extensions``): skill catalog, plugin trust states, sanitised MCP
  server definitions and the current write policy. It never spawns a server and
  never returns env values, tokens, or URL query strings.

Console writes (T1/T2):

- T1: per-server toggles/caps (enabled, trust, roles, tool allow/deny lists,
  max_tools) are stored in ``<runs_root>/_settings/mcp_overlay.json`` (0600) and
  layered over the file/plugin definitions for NEW runs. Executable definition
  fields (command/args/env/url) are never accepted here.
- T2: plugin trust/untrust is exposed through HTTP only when auth is enabled or
  ``AGENTLOOP_ALLOW_EXTENSION_WRITE=1``; the client must echo the reviewed
  sha256 so a plugin edited between review and approval is rejected.
"""
from __future__ import annotations

from pathlib import Path
import json
import os
from typing import Any

from .mcp_client import (
    MCPManager, McpConfigError, McpServerSpec,
    apply_server_patch, display_spec, load_mcp_config, validate_server_patch,
)
from .plugins import PluginHashMismatch, PluginManager
from .skills_runtime import SkillRuntime

MCP_OVERLAY_SCHEMA = 1


class ExtensionError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# Write policy (shared by the HTTP handlers and the overview)
# ---------------------------------------------------------------------------

def extension_write_policy(auth_enabled: bool = False) -> dict:
    """T1 (overlay on non-executable fields) is always open; T2 (plugin trust) needs a gate."""
    flag = str(os.environ.get("AGENTLOOP_ALLOW_EXTENSION_WRITE", "")).strip().lower() in ("1", "true", "yes", "on")
    return {
        "mcp_tier1": True,
        "mcp_define": False,
        "plugin_trust": bool(auth_enabled or flag),
    }


# ---------------------------------------------------------------------------
# Console overlay: <runs_root>/_settings/mcp_overlay.json
# ---------------------------------------------------------------------------

def overlay_path(runs_root: str | Path) -> Path:
    return Path(runs_root) / "_settings" / "mcp_overlay.json"


def _clean_overlay_entry(name: str, entry: Any) -> dict:
    if not isinstance(entry, dict) or not entry:
        raise McpConfigError("overlay entry must be a non-empty object")
    bad = sorted(k for k in entry if k not in ("enabled", "trust", "roles", "enabled_tools", "disabled_tools", "max_tools"))
    if bad:
        raise McpConfigError(f"overlay entry has non-editable fields: {bad}")
    return validate_server_patch(entry)


class McpOverlayStore:
    """Atomic, 0600 JSON overlay holding T1 console edits keyed by server name."""

    def __init__(self, runs_root: str | Path):
        self.runs_root = Path(runs_root)
        self.path = overlay_path(self.runs_root)

    def load(self) -> tuple[dict[str, dict], list[str]]:
        p = self.path
        if not p.exists():
            return {}, []
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {}, [f"mcp_overlay.json unreadable: {exc}"]
        if not isinstance(raw, dict) or not isinstance(raw.get("servers", {}), dict):
            return {}, ["mcp_overlay.json has invalid structure"]
        out: dict[str, dict] = {}
        errors: list[str] = []
        for name, entry in sorted((raw.get("servers") or {}).items()):
            try:
                out[name] = _clean_overlay_entry(name, entry)
            except McpConfigError as exc:
                errors.append(f"overlay[{name}]: {exc}")
        return out, errors

    def _write(self, servers: dict[str, dict]) -> None:
        p = self.path
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(p.parent, 0o700)
        except OSError:
            pass
        payload = {"schema": MCP_OVERLAY_SCHEMA, "servers": servers}
        tmp = p.with_name(p.name + f".tmp{os.getpid()}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, p)

    def put(self, name: str, patch: dict) -> dict:
        clean = validate_server_patch(patch)
        servers, _errors = self.load()
        merged = dict(servers.get(name) or {})
        merged.update(clean)
        servers[name] = merged
        self._write(servers)
        return merged

    def delete(self, name: str) -> bool:
        servers, _errors = self.load()
        if name not in servers:
            return False
        del servers[name]
        self._write(servers)
        return True


# ---------------------------------------------------------------------------
# Effective specs (file -> plugin -> overlay)
# ---------------------------------------------------------------------------

def _merge_specs(project_specs: list[McpServerSpec], plugin_specs: list[McpServerSpec]) -> list[McpServerSpec]:
    seen = {s.name for s in project_specs}
    out = list(project_specs)
    for spec in plugin_specs:
        if spec.name in seen:
            continue
        seen.add(spec.name)
        out.append(spec)
    return out


def _collect_effective(runs_root: str | Path, scan: dict, mcp_config: str | Path | None) -> dict:
    config_error: str | None = None
    try:
        project_specs = load_mcp_config(mcp_config)
    except McpConfigError as exc:
        project_specs = []
        config_error = str(exc)
    specs = _merge_specs(project_specs, scan["mcp_specs"])
    overlay, errors = McpOverlayStore(runs_root).load()
    by_name = {s.name: s for s in specs}
    overridden: set[str] = set()
    for name, patch in overlay.items():
        spec = by_name.get(name)
        if spec is None:
            errors = errors + [f"overlay[{name}]: unknown server (ignored; console cannot define new servers)"]
            continue
        try:
            by_name[name] = apply_server_patch(spec, patch)
            overridden.add(name)
        except McpConfigError as exc:
            errors = errors + [f"overlay[{name}]: {exc}"]
    return {
        "specs": [by_name[s.name] for s in specs], "config_error": config_error,
        "overridden": overridden, "errors": errors,
    }


def _plugin_row(p: dict) -> dict:
    return {k: p.get(k) for k in ("name", "state", "version", "description", "sha256", "skills", "mcp_servers", "error")}


def _plugin_manager(runs_root: str | Path, plugins_root: str | Path | None) -> PluginManager:
    return PluginManager(plugins_root, runs_root=runs_root)


# ---------------------------------------------------------------------------
# Per-run runtime
# ---------------------------------------------------------------------------

class ExtensionRuntime:
    """Per-run skills + MCP + plugin view (no HTTP). Applies the console overlay."""

    def __init__(self, runs_root: str | Path, skills_root: str | Path | None = None,
                 plugins_root: str | Path | None = None, mcp_config: str | Path | None = None):
        self.scan = _plugin_manager(runs_root, plugins_root).scan()
        self.skills = SkillRuntime(skills_root, extra=self.scan["skill_entries"])
        eff = _collect_effective(runs_root, self.scan, mcp_config)
        self.overlay_errors: list[str] = eff["errors"]
        self.mcp = MCPManager(eff["specs"], config_error=eff["config_error"])

    def connect(self) -> "ExtensionRuntime":
        self.mcp.connect_all()
        return self

    def close(self) -> None:
        self.mcp.close_all()

    def status(self) -> dict:
        return {
            "skills": self.skills.catalog(),
            "plugins": [_plugin_row(p) for p in self.scan["plugins"]],
            "mcp": self.mcp.status(),
        }


# ---------------------------------------------------------------------------
# Stateless console overview + write services
# ---------------------------------------------------------------------------

def extension_overview(runs_root: str | Path, skills_root: str | Path | None = None,
                       plugins_root: str | Path | None = None, mcp_config: str | Path | None = None,
                       auth_enabled: bool = False) -> dict:
    """Stateless console overview: never connects MCP servers, never exposes secrets."""
    scan = _plugin_manager(runs_root, plugins_root).scan()
    skills = SkillRuntime(skills_root, extra=scan["skill_entries"])
    eff = _collect_effective(runs_root, scan, mcp_config)
    servers: list[dict] = []
    for spec in eff["specs"]:
        row = display_spec(spec)
        row["overridden"] = spec.name in eff["overridden"]
        row["editable"] = True
        servers.append(row)
    return {
        "skills": {"catalog": skills.catalog(), "brief_chars": len(skills.brief())},
        "plugins": [_plugin_row(p) for p in scan["plugins"]],
        "mcp": {
            "config_error": eff["config_error"],
            "overlay_errors": list(eff["errors"]),
            "servers": servers,
            "note": "MCP 定义来自本地 mcp_servers.json（或 AGENTLOOP_MCP_CONFIG）与已信任插件的 mcp.json；"
                    "控制台只能写入非执行字段的管理覆盖（mcp_overlay.json），不能新增命令或出口。"
                    "默认 trust=read-only 只暴露 readOnlyHint 工具，工具仅对 lead/recon/hunter/trace 可见。",
        },
        "writes": extension_write_policy(auth_enabled),
    }


def update_mcp_override(runs_root: str | Path, name: str, patch: Any, *, skills_root: str | Path | None = None,
                        plugins_root: str | Path | None = None, mcp_config: str | Path | None = None) -> dict:
    if not isinstance(patch, dict):
        raise ExtensionError(400, "JSON object body required")
    try:
        clean = validate_server_patch(patch)
    except McpConfigError as exc:
        raise ExtensionError(400, str(exc)) from exc
    ov = extension_overview(runs_root, skills_root, plugins_root, mcp_config)
    known = {s["name"] for s in ov["mcp"]["servers"]}
    if name not in known:
        raise ExtensionError(404, f"mcp server not found: {name}")
    McpOverlayStore(runs_root).put(name, clean)
    ov2 = extension_overview(runs_root, skills_root, plugins_root, mcp_config)
    server = next(s for s in ov2["mcp"]["servers"] if s["name"] == name)
    return {"ok": True, "server": server, "applies_to": "new_runs", "changed_fields": sorted(clean)}


def reset_mcp_override(runs_root: str | Path, name: str, *, skills_root: str | Path | None = None,
                       plugins_root: str | Path | None = None, mcp_config: str | Path | None = None) -> dict:
    store = McpOverlayStore(runs_root)
    if not store.delete(name):
        raise ExtensionError(404, f"no console override for server: {name}")
    ov = extension_overview(runs_root, skills_root, plugins_root, mcp_config)
    server = next((s for s in ov["mcp"]["servers"] if s["name"] == name), None)
    return {"ok": True, "server": server, "applies_to": "new_runs"}


def require_plugin_write(auth_enabled: bool) -> None:
    if not extension_write_policy(auth_enabled)["plugin_trust"]:
        raise ExtensionError(
            403,
            "plugin trust writes are disabled: start with --auth (AGENTLOOP_AUTH=1) or set "
            "AGENTLOOP_ALLOW_EXTENSION_WRITE=1, or use CLI: python -m agentloop plugins trust|untrust <name>",
        )


def plugin_detail(runs_root: str | Path, plugins_root: str | Path | None, name: str) -> dict:
    try:
        return _plugin_manager(runs_root, plugins_root).detail(name)
    except FileNotFoundError as exc:
        raise ExtensionError(404, str(exc)) from exc
    except ValueError as exc:
        raise ExtensionError(400, str(exc)) from exc


def trust_plugin(runs_root: str | Path, plugins_root: str | Path | None, name: str,
                 expected_sha: str, auth_enabled: bool = False) -> dict:
    require_plugin_write(auth_enabled)
    expected = str(expected_sha or "").strip().lower()
    if not expected:
        raise ExtensionError(400, "sha256 is required (echo the hash you reviewed)")
    try:
        res = _plugin_manager(runs_root, plugins_root).trust(name, expected_sha=expected)
    except PluginHashMismatch as exc:
        raise ExtensionError(
            409,
            f"plugin content hash mismatch (content changed since review); current sha256: {exc.actual}",
        ) from exc
    except FileNotFoundError as exc:
        raise ExtensionError(404, str(exc)) from exc
    except ValueError as exc:
        raise ExtensionError(400, str(exc)) from exc
    return {"ok": True, **res, "applies_to": "new_runs"}


def untrust_plugin(runs_root: str | Path, plugins_root: str | Path | None, name: str,
                   auth_enabled: bool = False) -> dict:
    require_plugin_write(auth_enabled)
    try:
        removed = _plugin_manager(runs_root, plugins_root).untrust(name)
    except ValueError as exc:
        raise ExtensionError(400, str(exc)) from exc
    return {"ok": True, "name": name, "removed": bool(removed)}


# Re-exported for handlers/tests that want the editable field list.
__all__ = [
    "ExtensionError", "ExtensionRuntime", "McpOverlayStore", "extension_overview",
    "extension_write_policy", "overlay_path", "plugin_detail", "require_plugin_write",
    "reset_mcp_override", "trust_plugin", "untrust_plugin", "update_mcp_override",
]
