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

from PIL import Image, ImageDraw, ImageOps, ImageStat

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


def ocr_available() -> bool:
    try:
        import pytesseract  # noqa: F401
    except ImportError:
        return False
    return shutil.which("tesseract") is not None


def prepare_for_ocr(img: Image.Image) -> Image.Image:
    """Tesseract misreads small or dim light-on-dark dashboard text: grey, dark-on-light, 2x."""
    grey = img.convert("L")
    if ImageStat.Stat(grey).mean[0] < 128:
        grey = ImageOps.invert(grey)
    if max(grey.size) <= 2500:
        grey = grey.resize((grey.width * 2, grey.height * 2))
    return grey


def sensitive_words(words: dict, redact_ips: str = "public") -> list[tuple[int, str]]:
    """(index, kind) of OCR words to black out. `words` is pytesseract's image_to_data dict. Patterns run
    on whole lines, so a secret spread over several words ("Bearer <token>") is caught."""
    lines: dict[tuple, list[int]] = {}
    for i, word in enumerate(words["text"]):
        if (word or "").strip():
            key = (words["block_num"][i], words["par_num"][i], words["line_num"][i])
            lines.setdefault(key, []).append(i)
    found: dict[int, str] = {}
    for indexes in lines.values():
        line, spans = "", []
        for i in indexes:
            word = words["text"][i].strip()
            start = len(line) + 1 if line else 0
            line = f"{line} {word}" if line else word
            spans.append((start, start + len(word), i))
        matches = [(m.start(), m.end(), kind) for kind, pattern in SECRET_PATTERNS for m in pattern.finditer(line)]
        for m in IPV4.finditer(line):
            try:
                if _should_tokenise(ipaddress.IPv4Address(m.group(0)), redact_ips):
                    matches.append((m.start(), m.end(), "IP"))
            except ValueError:
                pass
        for start, end, kind in matches:
            for a, b, i in spans:
                if a < end and start < b:
                    found.setdefault(i, kind)
    return sorted(found.items())


def _overlaps(a: list[float], b: list[float]) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _extend_over_ink(grey: Image.Image, box: list[float]) -> list[float]:
    """Widen a box sideways until a blank gap, so the rest of a word that OCR cut short (for example where
    a panel border crosses it) is covered too. Over-covering is acceptable here; leaking a tail is not."""
    x0, y0, x1, y1 = (int(round(v)) for v in box)
    top, bottom = max(y0 + 2, 0), min(y1 - 2, grey.height)
    x0, x1 = max(x0, 0), min(x1, grey.width)
    if bottom <= top or x1 <= x0:
        return box
    band = grey.crop((0, top, grey.width, bottom))
    px = band.load()
    histogram = band.histogram()
    background = histogram.index(max(histogram))
    ink = [[abs(px[x, y] - background) > 40 for x in range(band.width)] for y in range(band.height)]
    rows = [row for row in ink if sum(row) < 0.6 * len(row)]  # ignore horizontal rules
    columns = [any(row[x] for row in rows) for x in range(band.width)]
    gap = max(4, round((y1 - y0) * 0.35))

    def grow(edge: int, step: int) -> int:
        last, blank, x = edge, 0, edge + step
        while 0 <= x < band.width and blank < gap:
            if columns[x]:
                last, blank = x, 0
            else:
                blank += 1
            x += step
        return last

    return [grow(x0, -1), y0, grow(x1 - 1, 1) + 1, y1]


def redact_image(data: bytes, redact_ips: str = "public") -> tuple[bytes, str, dict[str, int]]:
    """Return (image bytes, status, counts). status: "redacted" or "ocr_unavailable".
    OCR runs twice, on the image as is and on a cleaned-up copy; a word found by either pass is covered."""
    if not ocr_available():
        return data, "ocr_unavailable", {}
    import pytesseract

    img = Image.open(io.BytesIO(data)).convert("RGB")
    hits: list[tuple[list[float], str]] = []
    for view in (img, prepare_for_ocr(img)):
        words = pytesseract.image_to_data(view, output_type=pytesseract.Output.DICT)
        sx, sy = img.width / view.width, img.height / view.height
        for i, kind in sensitive_words(words, redact_ips):
            x, y, w, h = words["left"][i], words["top"][i], words["width"][i], words["height"][i]
            hits.append(([x * sx - 2, y * sy - 2, (x + w) * sx + 2, (y + h) * sy + 2], kind))
    grey = img.convert("L")
    hits = [(_extend_over_ink(grey, box), kind) for box, kind in hits]
    draw = ImageDraw.Draw(img)
    counts: dict[str, int] = {}
    counted: list[list[float]] = []
    for box, kind in hits:
        draw.rectangle(box, fill="black")
        if not any(_overlaps(box, other) for other in counted):
            counted.append(box)
            counts[kind] = counts.get(kind, 0) + 1
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), "redacted", counts
