"""Find indicator values in the (redacted) image with local OCR, so the UI can point at them.

Deterministic and independent of the model: a location is reported only when OCR reads a word equal to
the value. Indicators that appear only in logs, or were redacted, get no location.
"""
from __future__ import annotations

import io

from PIL import Image, ImageOps, ImageStat

from app.ingest.redactor import ocr_available

_PUNCT = "()[]{}<>,;:.'\"|=-"


def match_words(words: dict, width: int, height: int, value: str) -> list[list[float]]:
    """`words` is pytesseract's image_to_data dict. Returns [x, y, w, h] boxes normalised to 0..1."""
    want = value.strip().strip(_PUNCT).lower()
    if len(want) < 3:
        return []
    boxes = []
    for i, word in enumerate(words["text"]):
        if (word or "").strip().strip(_PUNCT).lower() == want:
            boxes.append([round(words["left"][i] / width, 4), round(words["top"][i] / height, 4),
                          round(words["width"][i] / width, 4), round(words["height"][i] / height, 4)])
    return boxes


def _for_ocr(img: Image.Image) -> Image.Image:
    """Tesseract misreads small light-on-dark dashboard text ("svc" as "sve"): grey, dark-on-light, 2x."""
    grey = img.convert("L")
    if ImageStat.Stat(grey).mean[0] < 128:
        grey = ImageOps.invert(grey)
    if max(grey.size) <= 2500:
        grey = grey.resize((grey.width * 2, grey.height * 2))
    return grey


def locate_values(image: bytes | None, values: list[str]) -> list[list[list[float]]]:
    """One list of boxes per value (empty when not found or OCR is unavailable)."""
    if not image or not values or not ocr_available():
        return [[] for _ in values]
    import pytesseract

    img = _for_ocr(Image.open(io.BytesIO(image)))
    words = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT)
    return [match_words(words, img.width, img.height, v) for v in values]
