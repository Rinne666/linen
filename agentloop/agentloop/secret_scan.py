"""SEC9: tiny stdlib secret scanner for CI (scans tracked/text files for committed credentials)."""
from __future__ import annotations

import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".runs", ".workbuddy", "node_modules", ".venv"}
MAX_BYTES = 1_500_000
PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]
_ALLOW_MARKERS = ("FAKE", "SENTINEL", "EXAMPLE", "REDACTED", "DUMMY", "DO-NOT", "NEVER-WRITE")


def scan(root: str | Path) -> list[dict]:
    root_p = Path(root)
    findings: list[dict] = []
    for path in sorted(root_p.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root_p).parts):
            continue
        if path.stat().st_size > MAX_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(m in line for m in _ALLOW_MARKERS):
                continue
            for name, rx in PATTERNS:
                if rx.search(line):
                    findings.append({"file": str(path.relative_to(root_p)), "line": lineno, "rule": name})
    return findings


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    root = args[0] if args else "."
    findings = scan(root)
    for f in findings:
        print(f"{f['file']}:{f['line']}: secret-like pattern {f['rule']}")
    print(f"secret-scan: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
