"""Private encrypted file storage manager outside the public web root."""

import os
from pathlib import Path
import uuid


class StorageError(Exception):
    """Raised when private storage operations fail."""


def generate_storage_filename() -> str:
    """Generate an opaque, cryptographically random physical filename."""
    return f"{uuid.uuid4().hex}.enc"


def resolve_safe_path(storage_root: str, filename: str) -> Path:
    """Resolve a filename strictly inside storage_root, preventing traversal."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise StorageError("Invalid storage filename.")

    root = Path(storage_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = (root / filename).resolve()

    if target.parent != root:
        raise StorageError("Resolved storage path escapes storage root.")
    return target


def write_temp_blob(storage_root: str, ciphertext: bytes) -> Path:
    """Write encrypted bytes to a unique temporary file inside storage_root."""
    temp_name = f".tmp_{uuid.uuid4().hex}"
    temp_path = resolve_safe_path(storage_root, temp_name)
    try:
        with open(temp_path, "wb") as fh:
            fh.write(ciphertext)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        cleanup_file(temp_path)
        raise StorageError("Failed to write encrypted temporary file.") from exc
    return temp_path


def promote_temp_blob(temp_path: Path, storage_root: str, final_filename: str) -> Path:
    """Atomically move a temporary encrypted file to its final unique path."""
    final_path = resolve_safe_path(storage_root, final_filename)
    if final_path.exists():
        raise StorageError("Target storage filename already exists.")
    try:
        os.replace(temp_path, final_path)
    except OSError as exc:
        raise StorageError("Failed to finalize encrypted file storage.") from exc
    return final_path


def cleanup_file(path: str | Path | None) -> None:
    """Safely remove a temporary or orphaned file if it exists."""
    if path is None:
        return
    try:
        p = Path(path)
        if p.exists() and p.is_file():
            p.unlink()
    except OSError:
        pass
