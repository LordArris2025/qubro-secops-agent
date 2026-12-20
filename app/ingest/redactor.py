"""Redaction before egress.

Text: regex patterns for secrets and PII, plus IPv4 tokenisation (IP_1, IP_2 ...).
Images: OCR with pytesseract, filled boxes over matching words. Best effort: if OCR is
unavailable the image is reported as not redacted and must not be sent to external APIs.
"""
from __future__ import annotations

import io
import ipaddress
import re
import shutil
from dataclasses import dataclass, field

from PIL import Image, ImageDraw

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("BEARER", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("API_KEY", re.compile(r"\b(?:sk|tvly|ghp|gho|xox[abp])[-_][A-Za-z0-9_-]{16,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)
    ip_map: dict[str, str] = field(default_factory=dict)  # stays local, never sent out


# Documentation ranges stand in for "public" addresses in synthetic data.
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _should_tokenise(ip: ipaddress.IPv4Address, mode: str) -> bool:
    if mode == "none":
        return False
    if ip.is_loopback or ip.is_unspecified:
        return False
    if mode == "all":
        return True
    return ip.is_global or any(ip in net for net in _DOC_NETS)


def redact_text(text: str, redact_ips: str = "public", ip_map: dict[str, str] | None = None) -> RedactionResult:
    counts: dict[str, int] = {}
    ip_map = {} if ip_map is None else ip_map
    for kind, pattern in SECRET_PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{kind}]", text)
        if n:
            counts[kind] = counts.get(kind, 0) + n

    def _ip(match: re.Match[str]) -> str:
        raw = match.group(0)
        try:
            ip = ipaddress.IPv4Address(raw)
        except ValueError:
            return raw
        if not _should_tokenise(ip, redact_ips):
            return raw
        token = ip_map.setdefault(raw, f"IP_{len(ip_map) + 1}")
        counts["IP"] = counts.get("IP", 0) + 1
        return token

    text = IPV4.sub(_ip, text)
    return RedactionResult(text=text, counts=counts, ip_map=ip_map)


def _word_kind(word: str, redact_ips: str) -> str | None:
    for kind, pattern in SECRET_PATTERNS:
        if kind != "PRIVATE_KEY" and pattern.search(word):
            return kind
    m = IPV4.search(word)
    if m:
        try:
            if _should_tokenise(ipaddress.IPv4Address(m.group(0)), redact_ips):
                return "IP"
        except ValueError:
            pass
    return None


def ocr_available() -> bool:
    try:
        import pytesseract  # noqa: F401
    except ImportError:
        return False
    return shutil.which("tesseract") is not None


def redact_image(data: bytes, redact_ips: str = "public") -> tuple[bytes, str, dict[str, int]]:
    """Return (image bytes, status, counts). status: "redacted" or "ocr_unavailable"."""
    if not ocr_available():
        return data, "ocr_unavailable", {}
    import pytesseract

    img = Image.open(io.BytesIO(data)).convert("RGB")
    info = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT)
    draw = ImageDraw.Draw(img)
    counts: dict[str, int] = {}
    for i, word in enumerate(info["text"]):
        word = (word or "").strip()
        if not word:
            continue
        kind = _word_kind(word, redact_ips)
        if kind:
            x, y, w, h = info["left"][i], info["top"][i], info["width"][i], info["height"][i]
            draw.rectangle([x - 1, y - 1, x + w + 1, y + h + 1], fill="black")
            counts[kind] = counts.get(kind, 0) + 1
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), "redacted", counts
