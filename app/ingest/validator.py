"""Upload validation: size, magic bytes, dimensions, EXIF stripping, hashing."""
from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass

from PIL import Image

MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_SIDE = 4096
TEXT_EXTENSIONS = {".txt", ".log", ".json", ".csv"}
IMAGE_EXTENSIONS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}


class UploadRejected(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Evidence:
    name: str
    kind: str  # "image" | "text"
    mime: str
    original_sha256: str
    data: bytes  # sanitised bytes (EXIF stripped for images)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(raw_files: list[tuple[str, bytes]]) -> str:
    """Stable fingerprint of an evidence set, based on the raw uploaded bytes."""
    return sha256_hex("|".join(sorted(sha256_hex(d) for _, d in raw_files)).encode())


def _sniff_image(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def _ext(name: str) -> str:
    return "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""


def validate_upload(name: str, data: bytes) -> Evidence:
    ext = _ext(name)
    original = sha256_hex(data)
    if ext in IMAGE_EXTENSIONS:
        if len(data) > MAX_IMAGE_BYTES:
            raise UploadRejected(413, f"{name}: image larger than {MAX_IMAGE_BYTES // (1024 * 1024)} MB")
        fmt = _sniff_image(data)
        if fmt is None or fmt != IMAGE_EXTENSIONS[ext]:
            raise UploadRejected(415, f"{name}: content does not match its image extension")
        try:
            img = Image.open(io.BytesIO(data))
            if max(img.size) > MAX_SIDE:
                raise UploadRejected(413, f"{name}: image side exceeds {MAX_SIDE}px")
            img.load()
            out = io.BytesIO()
            img.save(out, format=fmt)  # re-encode: drops EXIF and ancillary metadata
        except UploadRejected:
            raise
        except Exception as exc:  # corrupt or hostile image
            raise UploadRejected(415, f"{name}: unreadable image ({type(exc).__name__})") from exc
        return Evidence(name, "image", f"image/{fmt.lower()}", original, out.getvalue())
    if ext in TEXT_EXTENSIONS:
        if len(data) > MAX_TEXT_BYTES:
            raise UploadRejected(413, f"{name}: text larger than {MAX_TEXT_BYTES // (1024 * 1024)} MB")
        if b"\x00" in data:
            raise UploadRejected(415, f"{name}: binary content in a text file")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadRejected(415, f"{name}: text must be UTF-8") from exc
        return Evidence(name, "text", "text/plain", original, data)
    raise UploadRejected(415, f"{name}: unsupported file type")
