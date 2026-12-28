"""Extension composition: project skills + trusted plugin skills + MCP servers.

Two entry points:

- ``ExtensionRuntime`` — per-run object owned by ``AgentLoopRunner``; connects
  configured MCP servers (bounded by per-server startup timeouts) and exposes
  skill/MCP tools to the loop.
- ``extension_overview`` — stateless, process-free view for the console
  (``GET /api/extensions``): skill catalog, plugin trust states, and sanitised
  MCP server definitions. It never spawns a server and never returns env values,
  tokens, or URL query strings.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
import urllib.parse

from .mcp_client import MCPManager, McpConfigError, McpServerSpec, load_mcp_config
from .plugins import PluginManager
from .skills_runtime import SkillRuntime


def _display_spec(spec: McpServerSpec) -> dict:
    out: dict[str, Any] = {
        "name": spec.name, "transport": spec.transport, "enabled": spec.enabled,
        "trust": spec.trust, "roles": list(spec.roles), "max_tools": spec.max_tools,
    }
    if spec.transport == "stdio":
        out["command"] = spec.command
        out["args"] = list(spec.args)
        out["env_vars"] = list(spec.env_vars)
    else:
        parts = urllib.parse.urlsplit(spec.url)
        out["url"] = f"{parts.scheme}://{parts.netloc}{parts.path}"
        if spec.bearer_token_env_var:
            out["bearer_token_env_var"] = spec.bearer_token_env_var
    return out


def _plugin_row(p: dict) -> dict:
    return {k: p.get(k) for k in ("name", "state", "version", "description", "sha256", "skills", "mcp_servers", "error")}


def _merge_specs(project_specs: list[McpServerSpec], plugin_specs: list[McpServerSpec]) -> list[McpServerSpec]:
    seen = {s.name for s in project_specs}
    out = list(project_specs)
    for spec in plugin_specs:
        if spec.name in seen:
            continue
        seen.add(spec.name)
        out.append(spec)
    return out


class ExtensionRuntime:
    """Per-run skills + MCP + plugin view (no HTTP, no writes)."""

    def __init__(self, runs_root: str | Path, skills_root: str | Path | None = None,
                 plugins_root: str | Path | None = None, mcp_config: str | Path | None = None):
        self.scan = PluginManager(plugins_root, runs_root=runs_root).scan()
        self.skills = SkillRuntime(skills_root, extra=self.scan["skill_entries"])
        config_error: str | None = None
        try:
            project_specs = load_mcp_config(mcp_config)
        except McpConfigError as exc:
            project_specs = []
            config_error = str(exc)
        specs = _merge_specs(project_specs, self.scan["mcp_specs"])
        self.mcp = MCPManager(specs, config_error=config_error)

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


def extension_overview(runs_root: str | Path, skills_root: str | Path | None = None,
                       plugins_root: str | Path | None = None, mcp_config: str | Path | None = None) -> dict:
    """Stateless console overview: never connects MCP servers, never exposes secrets."""
    pm = PluginManager(plugins_root, runs_root=runs_root)
    scan = pm.scan()
    skills = SkillRuntime(skills_root, extra=scan["skill_entries"])
    config_error: str | None = None
    try:
        project_specs = load_mcp_config(mcp_config)
    except McpConfigError as exc:
        project_specs = []
        config_error = str(exc)
    specs = _merge_specs(project_specs, scan["mcp_specs"])
    return {
        "skills": {"catalog": skills.catalog(), "brief_chars": len(skills.brief())},
        "plugins": [_plugin_row(p) for p in scan["plugins"]],
        "mcp": {
            "config_error": config_error,
            "servers": [_display_spec(s) for s in specs],
            "note": "MCP 定义来自本地 mcp_servers.json（或 AGENTLOOP_MCP_CONFIG）与已信任插件的 mcp.json；"
                    "不提供 HTTP 写接口。默认 trust=read-only 只暴露 readOnlyHint 工具，工具仅对 lead/recon/hunter/trace 可见。",
        },
    }
