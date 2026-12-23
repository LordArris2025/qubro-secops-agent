import io

import pytest
from PIL import Image, ImageDraw, ImageFont

from app.ingest.redactor import ocr_available, redact_image, sensitive_words


def _words(*lines):
    d = {"text": [], "block_num": [], "par_num": [], "line_num": []}
    for n, line in enumerate(lines):
        for w in line.split():
            d["text"].append(w)
            d["block_num"].append(1)
            d["par_num"].append(1)
            d["line_num"].append(n)
    return d


def test_secret_spread_over_two_words_is_caught():
    hits = sensitive_words(_words("Authorization: Bearer FIXTUREfake0123456789abcdef", "peer 203.0.113.58 on 10.0.0.1"))
    assert hits == [(1, "BEARER"), (2, "BEARER"), (4, "IP")]


def test_words_on_different_lines_are_not_joined():
    assert sensitive_words(_words("Bearer", "FIXTUREfake0123456789abcdef")) == []


@pytest.mark.skipif(not ocr_available(), reason="tesseract not installed")
def test_dim_text_on_dark_background_is_covered():
    import pytesseract

    img = Image.new("RGB", (520, 80), (14, 20, 34))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=13)
    draw.text((12, 12), "peer 203.0.113.58 refused", font=font, fill=(120, 135, 160))
    draw.text((12, 44), "Authorization: Bearer FIXTUREfake0123456789abcdef", font=font, fill=(120, 135, 160))
    raw = io.BytesIO()
    img.save(raw, "PNG")
    out, status, counts = redact_image(raw.getvalue())
    view = Image.open(io.BytesIO(out)).convert("L")
    seen = pytesseract.image_to_string(view.resize((view.width * 3, view.height * 3))).lower()
    assert status == "redacted" and counts
    assert "203.0.113" not in seen and "fixturefake" not in seen


@pytest.mark.skipif(not ocr_available(), reason="tesseract not installed")
def test_token_crossed_by_a_panel_border_is_covered_to_its_end():
    from conftest import CASES

    raw = (CASES / "f06-secrets-redaction" / "dashboard.png").read_bytes()
    out, _, _ = redact_image(raw)
    tail = Image.open(io.BytesIO(out)).convert("L").crop((962, 200, 1000, 216))
    assert tail.getextrema()[1] < 120  # no light text left to the right of the border
