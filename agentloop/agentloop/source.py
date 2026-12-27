"""Frozen source snapshot + verbatim citation verification (stdlib only)."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

SOURCE_EXTS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java",
    ".kt", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".cs", ".swift",
    ".scala", ".sh", ".bash", ".sql", ".md", ".txt", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".css",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    "dist", "build", ".mypy_cache", ".pytest_cache", ".next", "target", ".idea",
}

MAX_FILE_BYTES = 1_500_000
MAX_FILES = 3000


class CitationError(ValueError):
    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class SourceAccessError(ValueError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FrozenSource:
    """Immutable snapshot copy of a target tree with SHA-256 integrity checks."""

    def __init__(self, snapshot_dir: Path, manifest: dict[str, dict], source_digest: str):
        self.snapshot_dir = Path(snapshot_dir).resolve()
        self.manifest = manifest
        self.source_digest = source_digest

    @classmethod
    def build(cls, target_dir: str | Path, dest_dir: str | Path) -> "FrozenSource":
        src = Path(target_dir).resolve()
        if not src.is_dir():
            raise ValueError(f"target_dir is not a directory: {target_dir}")
        dst = Path(dest_dir).resolve()
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True)

        candidates: list[Path] = []
        for root, dirs, files in os.walk(src):
            dirs[:] = sorted(
                d for d in dirs
                if d not in SKIP_DIRS and not d.startswith(".") and not (Path(root) / d).is_symlink()
            )
            for name in sorted(files):
                if name.startswith("."):
                    continue
                p = Path(root) / name
                # Never follow symlinks into files outside the authorized target tree.
                if p.is_symlink():
                    continue
                if p.suffix.lower() in SOURCE_EXTS:
                    candidates.append(p)
            if len(candidates) >= MAX_FILES:
                candidates = candidates[:MAX_FILES]
                break

        manifest: dict[str, dict] = {}
        for p in sorted(candidates):
            rel = p.relative_to(src).as_posix()
            data = p.read_bytes()
            if len(data) > MAX_FILE_BYTES or b"\x00" in data[:4096]:
                continue
            out = dst / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            manifest[rel] = {
                "sha256": _sha256(data),
                "bytes": len(data),
                "lines": len(data.decode("utf-8", errors="replace").splitlines()),
            }

        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        digest = _sha256(canonical.encode("utf-8"))
        return cls(dst, manifest, digest)

    def _safe_rel(self, file_path: str) -> str:
        raw = str(file_path or "").strip().replace("\\", "/")
        if "\x00" in raw:
            raise SourceAccessError("NUL byte in path")
        while raw.startswith("./"):
            raw = raw[2:]
        if raw.startswith("repo/"):
            raw = raw[5:]
        rel = raw.lstrip("/")
        parts = rel.split("/")
        if not rel or any(part in ("", ".", "..") for part in parts):
            raise SourceAccessError(f"unsafe relative path: {file_path!r}")
        if rel not in self.manifest:
            raise SourceAccessError(f"file not in frozen snapshot: {rel}")
        return rel

    def _read_lines_verified(self, rel: str) -> list[str]:
        p = self.snapshot_dir / rel
        try:
            data = p.read_bytes()
        except OSError as exc:
            raise SourceAccessError(f"cannot read snapshot file {rel}: {exc}") from exc
        if _sha256(data) != self.manifest[rel]["sha256"]:
            raise SourceAccessError(f"snapshot integrity check failed for {rel}")
        return data.decode("utf-8", errors="replace").splitlines()

    def list_files(self, pattern: str = "*") -> list[str]:
        pat = (pattern or "*").strip()
        return [
            rel for rel in sorted(self.manifest)
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pat)
        ]

    def read_slice(
        self, file_path: str, start_line: int = 1, end_line: int | None = None, max_lines: int = 200,
    ) -> dict:
        rel = self._safe_rel(file_path)
        lines = self._read_lines_verified(rel)
        total = len(lines)
        try:
            s = int(start_line)
        except (TypeError, ValueError):
            s = 1
        s = max(1, s)
        if end_line is None:
            e = total
        else:
            try:
                e = min(total, int(end_line))
            except (TypeError, ValueError):
                e = min(total, s + max_lines - 1)
        if s > total or e < s:
            return {
                "ok": False, "file": rel, "total_lines": total,
                "error": f"invalid line range {start_line}-{end_line} (file has {total} lines)",
            }
        truncated = (e - s + 1) > max_lines
        if truncated:
            e = s + max_lines - 1
        rows = [{"no": i, "code": lines[i - 1]} for i in range(s, e + 1)]
        return {
            "ok": True, "file": rel, "start_line": s, "end_line": e,
            "total_lines": total, "truncated": truncated, "lines": rows,
        }

    def grep(self, pattern: str, file_glob: str | None = None, max_results: int = 30) -> dict:
        if not pattern:
            return {"ok": False, "error": "empty pattern"}
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return {"ok": False, "error": f"invalid regex: {exc}"}
        files = self.list_files(file_glob or "*")
        hits: list[dict] = []
        for rel in files:
            lines = self._read_lines_verified(rel)
            for idx, line in enumerate(lines, 1):
                if rx.search(line):
                    hits.append({"file": rel, "line": idx, "code": line.strip()[:240]})
                    if len(hits) >= max_results:
                        return {"ok": True, "pattern": pattern, "hits": hits, "truncated": True}
        return {"ok": True, "pattern": pattern, "hits": hits, "truncated": False}

    def verify_citations(self, citations: list[dict] | None) -> list[dict]:
        if not isinstance(citations, list) or not citations:
            raise CitationError("empty_citations", "at least one citation is required")
        if len(citations) > 12:
            raise CitationError("too_many_citations", "at most 12 citations per fact")
        normalized: list[dict] = []
        for item in citations:
            if not isinstance(item, dict):
                raise CitationError("invalid_citation", "each citation must be an object")
            raw_file = item.get("file") or item.get("path") or ""
            try:
                rel = self._safe_rel(raw_file)
            except SourceAccessError as exc:
                raise CitationError("file_outside_snapshot", str(exc)) from exc
            ls = item.get("line_start", item.get("start_line", item.get("line")))
            le = item.get("line_end", item.get("end_line", ls))
            try:
                ls_i, le_i = int(ls), int(le)
            except (TypeError, ValueError) as exc:
                raise CitationError("invalid_line_range", f"non-integer line in {rel}") from exc
            lines = self._read_lines_verified(rel)
            total = len(lines)
            if ls_i < 1 or le_i < ls_i or le_i > total or (le_i - ls_i + 1) > 40:
                raise CitationError(
                    "line_out_of_range",
                    f"{rel}:{ls_i}-{le_i} invalid (file has {total} lines, max span 40)",
                )
            code = item.get("code", item.get("snippet", item.get("quote")))
            if not isinstance(code, str) or not code.strip():
                raise CitationError("missing_code", f"citation for {rel}:{ls_i} must include exact code")
            expected = "\n".join(lines[ls_i - 1:le_i])
            # Verbatim code: tolerate only a trailing newline, never leading/trailing whitespace edits.
            if code != expected and code.rstrip("\n") != expected:
                raise CitationError(
                    "code_mismatch",
                    f"code does not match {rel}:{ls_i}-{le_i}; expected verbatim source",
                )
            normalized.append({"file": rel, "line_start": ls_i, "line_end": le_i, "code": expected})
        return normalized
