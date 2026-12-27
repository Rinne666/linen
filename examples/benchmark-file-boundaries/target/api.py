from pathlib import Path

from .storage import load_document, load_attachment


def document(root: Path, key: str) -> bytes:
    return load_document(root, key)


def attachment(root: Path, key: str) -> bytes:
    return load_attachment(root, key)
