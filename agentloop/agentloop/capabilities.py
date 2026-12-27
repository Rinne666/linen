"""Capability surfaces for the console: tool catalog overlay + SKILL.md library.

Pure stdlib. Ports ARTEX's capability model (code owns handlers/permissions,
editable surface is prose + scalar defaults + skill files) with Cairn's fixed
role matrix as the authorization dimension and an append-only audit trail.

Hard boundaries (do not relax):
- Tool key, handler, JSON-Schema structure/required/types and the role matrix
  come from runtime.py code. Overrides can only change the model-facing
  description and per-scalar-parameter description/default.
- Tool overrides never touch verdict/review/runtime_verification invariants:
  role checks and gates stay enforced in runtime.py handlers.
- Skill files stay confined under the skills root (validated names, no `..`,
  no absolute paths, no symlink traversal). SKILL.md cannot be deleted alone.
- Every override edit / reset / skill mutation is appended to the audit table.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import time
from typing import Any

SKILL_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
MAX_FILE_BYTES = 512 * 1024
MAX_TEXT_CHARS = 200_000
_TOOL_DESC_MAX = 8000
_PARAM_DESC_MAX = 2000
_DEFAULT_STR_MAX = 4000
_CRITICAL_TOOLS = frozenset({
    "report_fact", "verify_runtime", "finish", "finish_subagent",
    "spawn_subagent", "spawn_subagents", "spawn_reviewers",
})


class CapabilityError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------------------
# Tool catalog (derived from runtime.py code, never persisted)
# ---------------------------------------------------------------------------

def build_tool_catalog() -> list[dict]:
    """Expand every role's code-defined tool set into one canonical catalog."""
    from .runtime import ROLE_DESCRIPTIONS, SPAWNABLE_ROLES, build_tool_schemas

    roles = ["lead"] + [r for r in SPAWNABLE_ROLES if r != "lead"]
    out: list[dict] = []
    by_key: dict[str, dict] = {}
    for role in roles:
        if role == "lead":
            schemas = build_tool_schemas("lead", 0, True, 2, True)
        else:
            schemas = build_tool_schemas(role, 1, False, 3, True)
        for s in schemas:
            key = s.get("name")
            if not key:
                continue
            if key not in by_key:
                entry = {
                    "key": key,
                    "description": s.get("description") or "",
                    "schema": s.get("parameters") or {"type": "object", "properties": {}, "required": []},
                    "roles": [],
                    "security_critical": key in _CRITICAL_TOOLS,
                }
                by_key[key] = entry
                out.append(entry)
            if role not in by_key[key]["roles"]:
                by_key[key]["roles"].append(role)
    order = {r: i for i, r in enumerate(roles)}
    for entry in out:
        entry["roles"].sort(key=lambda r: order.get(r, 999))
    return out


def catalog_roles() -> list[dict]:
    from .runtime import ROLE_DESCRIPTIONS
    return [{"role": k, "description": v} for k, v in ROLE_DESCRIPTIONS.items()]


def _is_scalar_type(t: Any) -> bool:
    return t in ("string", "integer", "number", "boolean")


def _validate_scalar_default(base_prop: dict, value: Any) -> Any:
    t = base_prop.get("type")
    if t == "string":
        if not isinstance(value, str):
            raise CapabilityError(400, "default must be a string")
        if len(value) > _DEFAULT_STR_MAX:
            raise CapabilityError(400, "string default too long")
        return value
    if t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise CapabilityError(400, "default must be an integer")
        return value
    if t == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise CapabilityError(400, "default must be a number")
        return value
    if t == "boolean":
        if not isinstance(value, bool):
            raise CapabilityError(400, "default must be a boolean")
        return value
    raise CapabilityError(400, f"defaults are only editable for scalar parameters (got type {t!r})")


def validate_tool_override(base: dict, description: Any, params: Any) -> tuple[str, dict]:
    """Validate an override against the code-defined base tool/schema."""
    if not isinstance(description, str):
        raise CapabilityError(400, "description must be a string")
    if len(description) > _TOOL_DESC_MAX:
        raise CapabilityError(400, "description too long")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise CapabilityError(400, "params must be an object keyed by parameter name")
    props = ((base.get("schema") or {}).get("properties") or {})
    clean: dict[str, dict] = {}
    for pname, edit in params.items():
        if pname not in props:
            raise CapabilityError(400, f"unknown parameter: {pname}")
        if not isinstance(edit, dict):
            raise CapabilityError(400, f"param {pname}: edit must be an object")
        pdesc = edit.get("description", "")
        if not isinstance(pdesc, str):
            raise CapabilityError(400, f"param {pname}: description must be a string")
        if len(pdesc) > _PARAM_DESC_MAX:
            raise CapabilityError(400, f"param {pname}: description too long")
        entry: dict[str, Any] = {"description": pdesc}
        if edit.get("has_default"):
            entry["has_default"] = True
            entry["default"] = _validate_scalar_default(props[pname], edit.get("default"))
        elif edit.get("has_default") is False and base_prop_has_default(props[pname]):
            entry["has_default"] = False
        clean[pname] = entry
    return description, clean


def base_prop_has_default(prop: dict) -> bool:
    return "default" in prop


def apply_tool_overrides(schemas: list[dict], overrides: dict[str, dict]) -> list[dict]:
    """Apply description / scalar-default overrides to code-built schemas (pure)."""
    if not overrides:
        return schemas
    out: list[dict] = []
    for s in schemas:
        ov = overrides.get(s.get("name") or s.get("key") or "")
        if not ov:
            out.append(s)
            continue
        ns = json.loads(json.dumps(s))
        desc = ov.get("description")
        if isinstance(desc, str) and desc.strip():
            ns["description"] = desc
        props = (((ns.get("parameters") or ns.get("schema")) or {}).get("properties") or {})
        for pname, edit in (ov.get("params") or {}).items():
            if pname not in props or not isinstance(edit, dict):
                continue
            prop = props[pname]
            pdesc = edit.get("description")
            if isinstance(pdesc, str) and pdesc.strip():
                prop["description"] = pdesc
            if edit.get("has_default") is True and "default" in edit:
                prop["default"] = edit["default"]
            elif edit.get("has_default") is False:
                prop.pop("default", None)
        out.append(ns)
    return out


def effective_tool_entry(base: dict, overrides: dict[str, dict]) -> dict:
    ov = overrides.get(base["key"])
    if ov:
        merged = apply_tool_overrides(
            [{"name": base["key"], "description": base["description"], "parameters": base["schema"]}], overrides
        )[0]
    else:
        merged = {"description": base["description"], "parameters": base["schema"]}
    return {
        "key": base["key"],
        "description": merged["description"],
        "schema": merged["parameters"],
        "base_description": base["description"],
        "base_schema": base["schema"],
        "roles": list(base["roles"]),
        "security_critical": bool(base.get("security_critical")),
        "overridden": bool(ov),
        "override": ov or None,
    }


# ---------------------------------------------------------------------------
# Persistent overlay + append-only audit (runs_root/_settings/capabilities.sqlite3)
# ---------------------------------------------------------------------------

class CapabilityStore:
    def __init__(self, runs_root: str | Path):
        self.runs_root = Path(runs_root)
        self.root = self.runs_root / "_settings"
        self.db_path = self.root / "capabilities.sqlite3"
        self._init()

    def _init(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        with self._db() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS tool_overrides ("
                "key TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', "
                "params TEXT NOT NULL DEFAULT '{}', updated_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS audit ("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, "
                "kind TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')"
            )
        try:
            if self.db_path.exists():
                os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _db(self):
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def tool_overrides(self) -> dict[str, dict]:
        with self._db() as conn:
            rows = conn.execute("SELECT key, description, params, updated_at FROM tool_overrides").fetchall()
        out: dict[str, dict] = {}
        for r in rows:
            try:
                params = json.loads(r["params"] or "{}")
            except json.JSONDecodeError:
                params = {}
            out[r["key"]] = {"description": r["description"] or "", "params": params, "updated_at": r["updated_at"]}
        return out

    def save_tool_override(self, key: str, description: str, params: dict, actor: str = "admin") -> None:
        now = time.time()
        with self._db() as conn:
            conn.execute(
                "INSERT INTO tool_overrides(key, description, params, updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET description=excluded.description, params=excluded.params, updated_at=excluded.updated_at",
                (key, description, json.dumps(params, ensure_ascii=False, sort_keys=True), now),
            )
        self.record_audit("tool", key, "override", json.dumps({
            "description_changed": True, "params": sorted(params.keys()),
        }, ensure_ascii=False), actor=actor)

    def reset_tool_override(self, key: str, actor: str = "admin") -> bool:
        with self._db() as conn:
            cur = conn.execute("DELETE FROM tool_overrides WHERE key=?", (key,))
            deleted = cur.rowcount > 0
        if deleted:
            self.record_audit("tool", key, "reset", "", actor=actor)
        return deleted

    def record_audit(self, kind: str, target: str, action: str, detail: str = "", actor: str = "admin") -> None:
        with self._db() as conn:
            conn.execute(
                "INSERT INTO audit(ts, actor, kind, target, action, detail) VALUES(?,?,?,?,?,?)",
                (time.time(), actor, kind, target, action, detail[:500]),
            )

    def audit(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._db() as conn:
            rows = conn.execute(
                "SELECT seq, ts, actor, kind, target, action, detail FROM audit ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


def load_tool_overrides(runs_root: str | Path) -> dict[str, dict]:
    """Read-only load used by the runtime; never creates files/directories."""
    db = Path(runs_root) / "_settings" / "capabilities.sqlite3"
    if not db.is_file():
        return {}
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT key, description, params FROM tool_overrides").fetchall()
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return {}
    out: dict[str, dict] = {}
    for r in rows:
        try:
            params = json.loads(r["params"] or "{}")
        except json.JSONDecodeError:
            params = {}
        out[r["key"]] = {"description": r["description"] or "", "params": params}
    return out


# ---------------------------------------------------------------------------
# SKILL.md library (filesystem, agentskills.io-style frontmatter)
# ---------------------------------------------------------------------------

def valid_skill_name(name: any) -> bool:
    return isinstance(name, str) and "--" not in name and bool(SKILL_NAME_RE.match(name))


def _yaml_label(text: str) -> str:
    """Render a single-line YAML scalar safely for the simple skill parser."""
    s = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    if s == "":
        return '""'
    if re.match(r"^[A-Za-z0-9_./ -]+$", s) and ": " not in s and not s.startswith(("-", "?", "!", "&", "*", "#")):
        return s
    return json.dumps(s, ensure_ascii=False)


def parse_skill_md(text: str) -> tuple[dict, str]:
    """Parse frontmatter + markdown body. Forgiving single-line key: value parser."""
    meta: dict[str, Any] = {"name": "", "description": "", "license": "", "compatibility": "", "mcps": []}
    if not text.startswith("---"):
        return meta, text
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return meta, text
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return meta, text
    for raw in lines[1:end]:
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "mcps":
            if value.startswith("[") and value.endswith("]"):
                inner = value[1:-1].strip()
                meta["mcps"] = [x.strip().strip("'\"") for x in inner.split(",") if x.strip()] if inner else []
            else:
                meta["mcps"] = [x.strip() for x in value.split(",") if x.strip()] if value else []
            continue
        if key not in ("name", "description", "license", "compatibility"):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            if value[0] == '"':
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    value = value[1:-1]
            else:
                value = value[1:-1]
        meta[key] = value
    body = "\n".join(lines[end + 1:])
    if body.startswith("\n"):
        body = body[1:]
    return meta, body


def render_skill_md(meta: dict, body: str) -> str:
    lines = ["---", f"name: {meta.get('name', '')}", f"description: {_yaml_label(meta.get('description', ''))}"]
    if meta.get("license"):
        lines.append(f"license: {_yaml_label(meta['license'])}")
    if meta.get("compatibility"):
        lines.append(f"compatibility: {_yaml_label(meta['compatibility'])}")
    mcps = meta.get("mcps") or []
    if mcps:
        lines.append("mcps: [" + ", ".join(str(m).strip() for m in mcps if str(m).strip()) + "]")
    lines.append("---")
    text = "\n".join(lines) + "\n"
    if body and not body.startswith("\n"):
        text += "\n" if body.strip() else ""
    text += body or ""
    if not text.endswith("\n"):
        text += "\n"
    return text


def _clean_rel_path(rel: str) -> str:
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise CapabilityError(400, "invalid path")
    if "\\" in rel:
        raise CapabilityError(400, "invalid path separator")
    if rel.startswith("/"):
        raise CapabilityError(400, "absolute paths are not allowed")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise CapabilityError(400, "path traversal is not allowed")
    return "/".join(parts)


def _check_no_symlink(base: Path, parts: list[str]) -> None:
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise CapabilityError(400, "symlinks are not allowed inside skill directories")


class SkillStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def _ensure_root(self) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        return self.root.resolve()

    def _skill_dir(self, name: str, must_exist: bool = True) -> tuple[Path, Path]:
        if not valid_skill_name(name):
            raise CapabilityError(400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens")
        root = self._ensure_root()
        target = root / name
        if target.is_symlink():
            raise CapabilityError(400, "skill directory must not be a symlink")
        if must_exist:
            if not target.is_dir():
                raise CapabilityError(404, f"skill not found: {name}")
            real = target.resolve()
            if real.parent != root:
                raise CapabilityError(400, "invalid skill path")
        return root, target

    def _walk_files(self, skill_dir: Path) -> list[str]:
        out: list[str] = []
        for base, dirs, files in os.walk(skill_dir, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink())
            for fn in sorted(files):
                p = Path(base) / fn
                if p.is_symlink():
                    continue
                rel = p.relative_to(skill_dir).as_posix()
                out.append(rel)
        return sorted(out)

    def _load_meta(self, name: str, skill_dir: Path) -> dict:
        md = skill_dir / "SKILL.md"
        meta: dict[str, Any] = {"name": name, "description": "", "license": "", "compatibility": "", "mcps": []}
        if md.is_file() and not md.is_symlink():
            try:
                parsed, _body = parse_skill_md(md.read_text(encoding="utf-8", errors="replace"))
                for k in ("description", "license", "compatibility"):
                    meta[k] = parsed.get(k) or ""
                meta["mcps"] = parsed.get("mcps") or []
                if parsed.get("name"):
                    meta["frontmatter_name"] = parsed["name"]
            except OSError:
                pass
        return meta

    def list_skills(self) -> list[dict]:
        root = self._ensure_root()
        out: list[dict] = []
        for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir():
                continue
            if not valid_skill_name(entry.name):
                continue
            meta = self._load_meta(entry.name, entry)
            out.append({
                "name": entry.name,
                "description": meta.get("description") or "",
                "license": meta.get("license") or "",
                "compatibility": meta.get("compatibility") or "",
                "mcps": meta.get("mcps") or [],
                "files": self._walk_files(entry),
                "calls": 0,
                "tasks": 0,
                "usage_agents": [],
                "last_used": None,
            })
        return out

    def list_files(self, name: str) -> list[str]:
        _root, skill_dir = self._skill_dir(name)
        return self._walk_files(skill_dir)

    def read_file(self, name: str, rel: str) -> dict:
        _root, skill_dir = self._skill_dir(name)
        rel = _clean_rel_path(rel)
        parts = rel.split("/")
        _check_no_symlink(skill_dir, parts)
        target = skill_dir.joinpath(*parts)
        if not target.is_file():
            raise CapabilityError(404, f"file not found: {rel}")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise CapabilityError(400, "file too large to edit in the console (max 512 KiB)")
        try:
            content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise CapabilityError(400, "binary files are not editable in the console")
        return {"file": rel, "content": content}

    def write_file(self, name: str, rel: str, content: Any) -> dict:
        _root, skill_dir = self._skill_dir(name)
        rel = _clean_rel_path(rel)
        if not isinstance(content, str):
            raise CapabilityError(400, "content must be a string")
        if len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise CapabilityError(400, "content too large (max 512 KiB)")
        parts = rel.split("/")
        _check_no_symlink(skill_dir, parts)
        target = skill_dir.joinpath(*parts)
        if target.exists() and target.is_dir():
            raise CapabilityError(400, f"path is a directory: {rel}")
        if rel == "SKILL.md":
            parsed, _ = parse_skill_md(content)
            if not parsed.get("name"):
                raise CapabilityError(400, "SKILL.md frontmatter must contain name")
            if not parsed.get("description"):
                raise CapabilityError(400, "SKILL.md frontmatter must contain description")
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-verify after mkdir that no path component escaped or is a symlink.
        real_base = skill_dir.resolve()
        real_target = target.resolve()
        if real_base not in real_target.parents:
            raise CapabilityError(400, "path escapes skill directory")
        _check_no_symlink(skill_dir, parts)
        target.write_text(content, encoding="utf-8")
        return {"ok": True, "file": rel}

    def delete_file(self, name: str, rel: str) -> dict:
        _root, skill_dir = self._skill_dir(name)
        rel = _clean_rel_path(rel)
        if rel == "SKILL.md":
            raise CapabilityError(400, "SKILL.md cannot be deleted alone; delete the whole skill instead")
        parts = rel.split("/")
        _check_no_symlink(skill_dir, parts)
        target = skill_dir.joinpath(*parts)
        if not target.exists():
            raise CapabilityError(404, f"path not found: {rel}")
        if target.is_dir():
            if any(target.iterdir()):
                raise CapabilityError(400, "directory is not empty; delete its files first")
            target.rmdir()
        else:
            target.unlink()
        return {"deleted": rel}

    def _write_skill_md(self, skill_dir: Path, meta: dict, body: str) -> None:
        text = render_skill_md(meta, body)
        parsed, _ = parse_skill_md(text)
        if not parsed.get("name") or not parsed.get("description"):
            raise CapabilityError(400, "SKILL.md frontmatter failed to round-trip")
        (skill_dir / "SKILL.md").write_text(text, encoding="utf-8")

    def create_skill(self, name: str, description: str, license: str = "", compatibility: str = "",
                     mcps: list[str] | None = None, instructions: str = "") -> dict:
        if not valid_skill_name(name):
            raise CapabilityError(400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens")
        if not isinstance(description, str) or not description.strip():
            raise CapabilityError(400, "description is required")
        mcps_clean = []
        if mcps is not None:
            if not isinstance(mcps, list) or not all(isinstance(x, str) for x in mcps):
                raise CapabilityError(400, "mcps must be a list of strings")
            mcps_clean = [x.strip() for x in mcps if x.strip()]
        if len(mcps_clean) > 32:
            raise CapabilityError(400, "too many mcps entries")
        root, target = self._skill_dir(name, must_exist=False)
        if target.exists():
            raise CapabilityError(409, f"skill already exists: {name}")
        target.mkdir(parents=False, exist_ok=False)
        try:
            meta = {"name": name, "description": description.strip(), "license": (license or "").strip(),
                    "compatibility": (compatibility or "").strip(), "mcps": mcps_clean}
            body = instructions if (isinstance(instructions, str) and instructions.strip()) else (
                f"# {name}\n\n<!-- Describe step-by-step audit instructions in Markdown. -->\n\n1. \n2. \n3. \n"
            )
            self._write_skill_md(target, meta, body)
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
        return {"name": name}

    def update_meta(self, name: str, patch: dict) -> dict:
        _root, skill_dir = self._skill_dir(name)
        md = skill_dir / "SKILL.md"
        if not md.is_file() or md.is_symlink():
            raise CapabilityError(404, "SKILL.md not found")
        parsed, body = parse_skill_md(md.read_text(encoding="utf-8", errors="replace"))
        if "description" in patch and patch["description"] is not None:
            if not isinstance(patch["description"], str) or not patch["description"].strip():
                raise CapabilityError(400, "description must be a non-empty string")
            parsed["description"] = patch["description"].strip()
        for k in ("license", "compatibility"):
            if k in patch and patch[k] is not None:
                if not isinstance(patch[k], str):
                    raise CapabilityError(400, f"{k} must be a string")
                parsed[k] = patch[k].strip()
        if "mcps" in patch and patch["mcps"] is not None:
            if not isinstance(patch["mcps"], list) or not all(isinstance(x, str) for x in patch["mcps"]):
                raise CapabilityError(400, "mcps must be a list of strings")
            parsed["mcps"] = [x.strip() for x in patch["mcps"] if x.strip()]
        meta = {"name": name, "description": parsed.get("description") or "",
                "license": parsed.get("license") or "", "compatibility": parsed.get("compatibility") or "",
                "mcps": parsed.get("mcps") or []}
        self._write_skill_md(skill_dir, meta, body)
        return {"ok": True, "skill": {"name": name, **{k: meta[k] for k in ("description", "license", "compatibility", "mcps")}}}

    def delete_skill(self, name: str) -> dict:
        _root, skill_dir = self._skill_dir(name)
        shutil.rmtree(skill_dir)
        return {"deleted": name}
