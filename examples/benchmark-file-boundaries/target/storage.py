from pathlib import Path


def load_document(root: Path, key: str) -> bytes:
    candidate = root / key
    return candidate.read_bytes()


def load_attachment(root: Path, key: str) -> bytes:
    base = root.resolve(strict=True)
    candidate = (base / key).resolve(strict=True)
    if not candidate.is_relative_to(base):
        raise PermissionError("Document key is outside the configured storage root")
    return candidate.read_bytes()
