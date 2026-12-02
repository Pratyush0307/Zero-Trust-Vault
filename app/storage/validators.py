"""Upload validation service (filename, size, extension, MIME, magic bytes)."""

from dataclasses import dataclass
from pathlib import Path
from flask import current_app
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

_BLOCKED_MIMETYPES = {
    "text/html",
    "application/javascript",
    "text/javascript",
    "image/svg+xml",
    "application/x-msdownload",
    "application/x-sh",
    "application/x-executable",
}


@dataclass
class ValidatedUpload:
    """Validated upload payload and sanitized metadata."""

    display_filename: str
    extension: str
    mime_type: str
    plaintext: bytes


def _check_magic_bytes(ext: str, data: bytes) -> bool:
    """Perform content-based signature verification for supported file types."""
    if ext == "pdf":
        return data.startswith(b"%PDF-")
    if ext == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {"jpg", "jpeg"}:
        return data.startswith(b"\xff\xd8\xff")
    if ext in {"docx", "xlsx"}:
        return data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06")
    if ext in {"txt", "csv"}:
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def validate_upload(file_obj: FileStorage | None) -> tuple[bool, ValidatedUpload | None, str | None]:
    """Validate uploaded file presence, filename, size, type, and content signature."""
    if file_obj is None:
        return False, None, "No file part was provided."

    raw_name = (file_obj.filename or "").strip()
    if not raw_name:
        return False, None, "Please select a file to upload."

    if len(raw_name) > 255:
        return False, None, "Filename exceeds the maximum length of 255 characters."

    if ".." in raw_name or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        return False, None, "Invalid filename."

    safe_name = secure_filename(raw_name)
    if not safe_name or "." not in safe_name:
        return False, None, "File must have a valid name and extension."

    ext = Path(safe_name).suffix.lstrip(".").lower()
    allowed_exts = set(current_app.config.get("ALLOWED_FILE_EXTENSIONS", ()))
    if ext not in allowed_exts:
        return False, None, f"File type '.{ext}' is not permitted."

    mimetype = (file_obj.mimetype or "application/octet-stream").strip().lower()
    if mimetype in _BLOCKED_MIMETYPES:
        return False, None, "This MIME type is not permitted."

    max_size = int(current_app.config.get("MAX_CONTENT_LENGTH", 25 * 1024 * 1024))
    file_obj.stream.seek(0)
    data = file_obj.stream.read(max_size + 1)

    if len(data) == 0:
        return False, None, "Empty files cannot be uploaded."
    if len(data) > max_size:
        return False, None, "File exceeds the maximum allowed upload size."

    if not _check_magic_bytes(ext, data):
        return False, None, "File content does not match its declared file extension."

    return True, ValidatedUpload(
        display_filename=safe_name,
        extension=ext,
        mime_type=mimetype[:127],
        plaintext=data,
    ), None
