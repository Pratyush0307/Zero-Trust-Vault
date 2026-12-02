"""Canonical Additional Authenticated Data (AAD) serialization helpers."""

import json
from typing import Any


def build_file_aad(
    *,
    file_id: str,
    owner_id: int | str,
    encryption_version: int = 1,
    extra_metadata: dict[str, Any] | None = None,
) -> bytes:
    """Build deterministic AAD binding immutable file identity and version."""
    payload: dict[str, Any] = {
        "file_id": str(file_id),
        "owner_id": str(owner_id),
        "encryption_version": int(encryption_version),
    }
    if extra_metadata:
        payload["meta"] = extra_metadata

    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def build_wrapping_aad(
    *,
    file_id: str,
    kek_version: str,
    key_version: int = 1,
) -> bytes:
    """Build deterministic AAD binding a wrapped DEK to its file and key versions."""
    payload = {
        "file_id": str(file_id),
        "kek_version": str(kek_version),
        "key_version": int(key_version),
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
