"""Content-addressed, read-verified artifact store local to one agentloop run."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from ..redact import redact_bytes

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class ArtifactError(ValueError):
    pass


class ArtifactStore:
    def __init__(self, root: str | Path, secrets: list[str] | tuple[str, ...] | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._secrets = tuple(s for s in (secrets or ()) if isinstance(s, str) and len(s) >= 4)

    def put_bytes(self, data: bytes) -> str:
        data = redact_bytes(data, self._secrets)
        digest = hashlib.sha256(data).hexdigest()
        target = self.root / digest
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise ArtifactError(f"existing artifact failed sha256 verification: {digest}")
            return digest
        fd, tmp = tempfile.mkstemp(prefix=".art-", dir=str(self.root))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return digest

    def put_json(self, value: Any) -> str:
        data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self.put_bytes(data)

    def get_bytes(self, sha256: str) -> bytes:
        if not isinstance(sha256, str) or not _SHA_RE.match(sha256):
            raise ArtifactError("artifact id must be a 64-char lowercase hex sha256")
        p = self.root / sha256
        if not p.is_file():
            raise ArtifactError(f"artifact not found: {sha256}")
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ArtifactError(f"artifact integrity check failed: {sha256}")
        return data
