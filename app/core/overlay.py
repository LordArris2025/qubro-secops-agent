"""Validate model-returned bounding boxes before the UI draws them.
Boxes are [x, y, w, h] in normalised image coordinates (0..1)."""
from __future__ import annotations

import math

from app.schemas import VisualFinding

EPS = 1e-6
MIN_AREA = 0.0002
MAX_AREA = 0.85


def box_problem(bbox: list[float]) -> str | None:
    if len(bbox) != 4 or any(not isinstance(v, (int, float)) or not math.isfinite(v) for v in bbox):
        return "not four finite numbers"
    x, y, w, h = bbox
    if x < -EPS or y < -EPS or w <= 0 or h <= 0:
        return "negative origin or empty size"
    if x + w > 1 + EPS or y + h > 1 + EPS:
        return "outside the image"
    area = w * h
    if area < MIN_AREA:
        return "implausibly small"
    if area > MAX_AREA:
        return "covers almost the whole image"
    return None


def validate_boxes(findings: list[VisualFinding]) -> tuple[list[dict], list[dict]]:
    valid, dropped = [], []
    for f in findings:
        problem = box_problem(f.bbox)
        item = {"description": f.description, "bbox": f.bbox, "confidence": f.confidence}
        if problem:
            dropped.append({**item, "reason": problem})
        else:
            valid.append(item)
    return valid, dropped


def iou(a: list[float], b: list[float]) -> float:
    ax2, ay2, bx2, by2 = a[0] + a[2], a[1] + a[3], b[0] + b[2], b[1] + b[3]
    iw = max(0.0, min(ax2, bx2) - max(a[0], b[0]))
    ih = max(0.0, min(ay2, by2) - max(a[1], b[1]))
    inter = iw * ih
    union = a[2] * a[3] + b[2] * b[3] - inter
    return inter / union if union > 0 else 0.0
