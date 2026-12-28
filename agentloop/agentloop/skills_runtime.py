"""Skill runtime: validated skill catalog + progressive-disclosure readers.

The console library (``capabilities.SkillStore``) owns writes; this module owns the
read-only runtime view used by agents:

- Only ``name`` + ``description`` from every valid SKILL.md (frontmatter-validated,
  name-regex-validated, symlink-free) is injected into prompts as a tiny catalog.
- Bodies are read on demand via the ``read_skill`` tool; referenced files via
  ``read_skill_file`` (relative paths confined to the skill directory).
- Skills are method guidance only: they never grant tool permissions and their
  text is never source evidence (citations are still verified against the frozen
  snapshot by the runtime).
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import os
import re
from typing import Any

from .capabilities import parse_skill_md, valid_skill_name

MAX_SKILL_BODY_CHARS = 12_000
MAX_SKILL_FILE_BYTES = 64 * 1024
SKILL_BRIEF_MAX_CHARS = 1_800
PLUGIN_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")


def default_skills_root() -> Path:
    return Path(__file__).resolve().parent.parent / "skills"


def valid_skill_ref(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    if ":" in name:
        return bool(PLUGIN_SKILL_NAME_RE.match(name))
    return valid_skill_name(name)


def _clean_rel_path(rel: Any) -> str:
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise ValueError("invalid path")
    if "\\" in rel:
        raise ValueError("invalid path separator")
    if rel.startswith("/"):
        raise ValueError("absolute paths are not allowed")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("path traversal is not allowed")
    return "/".join(parts)


def _no_symlink(base: Path, parts: list[str]) -> None:
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("symlinks are not allowed inside skill directories")


def _walk_files(skill_dir: Path, limit: int = 200) -> list[str]:
    out: list[str] = []
    for base, dirs, files in os.walk(skill_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink())
        for fn in sorted(files):
            p = Path(base) / fn
            if p.is_symlink():
                continue
            out.append(p.relative_to(skill_dir).as_posix())
            if len(out) >= limit:
                return sorted(out)
    return sorted(out)


class SkillRuntime:
    """Read-only skill catalog over the project skills root plus trusted plugin skills."""

    def __init__(self, root: str | Path | None = None, extra: list[dict] | None = None):
        self.root = Path(root) if root is not None else default_skills_root()
        # extra: [{"name": "<plugin>:<skill>", "dir": Path, "source": "plugin:<plugin>"}]
        self.extra = list(extra or [])
        self._catalog: list[dict] | None = None
        self._dirs: dict[str, Path] = {}

    # ------------------------------------------------------------ discovery

    def catalog(self) -> list[dict]:
        if self._catalog is not None:
            return list(self._catalog)
        entries: list[dict] = []
        dirs: dict[str, Path] = {}
        if self.root.is_dir() and not self.root.is_symlink():
            for entry in sorted(self.root.iterdir(), key=lambda p: p.name.lower()):
                if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir():
                    continue
                if not valid_skill_name(entry.name):
                    continue
                meta = self._meta(entry)
                if meta is None:
                    continue
                entries.append({"name": entry.name, "description": meta["description"], "source": "project"})
                dirs[entry.name] = entry
        for item in self.extra:
            name = item.get("name")
            d = Path(item.get("dir") or "")
            if not valid_skill_ref(name) or not d.is_dir() or d.is_symlink():
                continue
            meta = self._meta(d)
            if meta is None:
                continue
            entries.append({"name": name, "description": meta["description"], "source": item.get("source") or "plugin"})
            dirs[name] = d
        entries.sort(key=lambda e: e["name"])
        self._catalog = entries
        self._dirs = dirs
        return list(entries)

    @staticmethod
    def _meta(skill_dir: Path) -> dict | None:
        md = skill_dir / "SKILL.md"
        if not md.is_file() or md.is_symlink():
            return None
        try:
            text = md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        parsed, _body = parse_skill_md(text)
        if not parsed.get("name") or not parsed.get("description"):
            return None  # same admission rule as console CRUD: frontmatter must carry name + description
        return {"name": parsed["name"], "description": parsed["description"]}

    # ------------------------------------------------------------ prompt brief

    def brief(self, max_chars: int = SKILL_BRIEF_MAX_CHARS) -> str:
        """Tiny always-on catalog: one line per skill, capped. Empty string when none."""
        lines: list[str] = []
        used = 0
        for e in self.catalog():
            desc = " ".join(e["description"].split())
            if len(desc) > 160:
                desc = desc[:157].rstrip() + "..."
            line = f"- {e['name']}: {desc}"
            if used + len(line) + 1 > max_chars:
                lines.append(f"- ... ({len(self.catalog()) - len(lines)} more; call read_skill by name)")
                break
            lines.append(line)
            used += len(line) + 1
        return "\n".join(lines)

    def catalog_sha(self) -> str:
        payload = json.dumps(self.catalog(), ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------ on-demand reads

    def _resolve(self, name: Any) -> Path:
        self.catalog()
        if not valid_skill_ref(name):
            raise ValueError("invalid skill name")
        d = self._dirs.get(name)
        if d is None:
            raise KeyError(name)
        if d.is_symlink() or not d.is_dir():
            raise KeyError(name)
        return d

    def read(self, name: Any) -> dict:
        try:
            d = self._resolve(name)
        except ValueError as exc:
            return {"ok": False, "error": "invalid_skill_name", "detail": str(exc), "retryable": False}
        except KeyError:
            return {
                "ok": False, "error": "skill_not_found", "retryable": False,
                "detail": f"未知技能：{name}",
                "hint": "只能使用系统提示 SKILLS_AVAILABLE 中列出的技能名。",
            }
        md = d / "SKILL.md"
        if not md.is_file() or md.is_symlink():
            return {"ok": False, "error": "skill_not_found", "detail": "SKILL.md missing", "retryable": False}
        try:
            raw = md.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"ok": False, "error": "skill_unreadable", "detail": str(exc), "retryable": False}
        parsed, body = parse_skill_md(raw)
        truncated = False
        if len(body) > MAX_SKILL_BODY_CHARS:
            body = body[:MAX_SKILL_BODY_CHARS]
            truncated = True
        out = {
            "ok": True, "name": name, "description": parsed.get("description") or "",
            "body": body, "truncated": truncated, "files": _walk_files(d)[:100],
            "note": "技能正文是审计方法指导，不是源码证据：不得作为 citation、verdict 或 runtime_verification 的依据；可继续用 read_skill_file 读其附件。",
        }
        return out

    def read_file(self, name: Any, rel: Any) -> dict:
        try:
            d = self._resolve(name)
        except ValueError as exc:
            return {"ok": False, "error": "invalid_skill_name", "detail": str(exc), "retryable": False}
        except KeyError:
            return {"ok": False, "error": "skill_not_found", "detail": f"unknown skill: {name}", "retryable": False}
        try:
            rel = _clean_rel_path(rel)
            parts = rel.split("/")
            _no_symlink(d, parts)
        except ValueError as exc:
            return {"ok": False, "error": "invalid_path", "detail": str(exc), "retryable": False}
        target = d.joinpath(*parts)
        if not target.is_file():
            return {"ok": False, "error": "file_not_found", "detail": rel, "retryable": False}
        try:
            size = target.stat().st_size
        except OSError as exc:
            return {"ok": False, "error": "skill_unreadable", "detail": str(exc), "retryable": False}
        if size > MAX_SKILL_FILE_BYTES:
            return {
                "ok": False, "error": "file_too_large", "retryable": False,
                "detail": f"{rel} 超过 {MAX_SKILL_FILE_BYTES} 字节上限，技能附件仅支持按需读取小文本文件。",
            }
        try:
            content = target.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            return {"ok": False, "error": "binary_not_supported", "detail": rel, "retryable": False}
        return {
            "ok": True, "name": name, "file": rel, "content": content,
            "note": "技能附件是参考文档/脚本，不是源码证据；不要将其内容当作 citation 或 verdict 依据。",
        }
