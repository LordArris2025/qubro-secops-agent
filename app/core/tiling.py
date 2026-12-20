"""Tiling fallback for large screenshots.

Vision models read small text badly when a big dashboard is downscaled to fit. When the
(already redacted) image is large, we send one downscaled OVERVIEW of the whole image plus
overlapping full-resolution TILES, then merge the answers:

  * boxes from a tile are remapped to normalised coordinates of the FULL image
  * near-duplicate boxes (IoU >= 0.5, from overlapping tiles) keep the higher confidence
  * IOCs, claims, hypotheses, actions and topology are de-duplicated and re-numbered

Only the overview call carries the text evidence; tile calls carry the image only, so text
is not paid for (or leaked to the model) once per tile. Tiling never changes what gets
redacted: it runs on the redacted image bytes.
"""
from __future__ import annotations

import io
from dataclasses import dataclass

from PIL import Image

from app.core.overlay import iou

DEDUPE_IOU = 0.5


@dataclass(frozen=True)
class Tile:
    x: int
    y: int
    w: int
    h: int


def needs_tiling(width: int, height: int, max_side: int) -> bool:
    return max(width, height) > max_side


def _starts(length: int, size: int, step: int) -> list[int]:
    if length <= size:
        return [0]
    out = list(range(0, length - size, step))
    out.append(length - size)  # last tile is flush with the edge
    return out


def plan_tiles(width: int, height: int, tile_size: int, overlap: float, max_tiles: int) -> list[Tile]:
    """Overlapping grid covering the whole image. If the grid would exceed max_tiles the tile
    size grows (fewer, larger tiles) instead of leaving part of the image unread."""
    if not 0 <= overlap < 0.5:
        raise ValueError("overlap must be in [0, 0.5)")
    size = max(64, tile_size)
    while True:
        step = max(1, int(size * (1 - overlap)))
        xs, ys = _starts(width, size, step), _starts(height, size, step)
        if len(xs) * len(ys) <= max_tiles or size >= max(width, height):
            break
        size = int(size * 1.25) + 1
    tw, th = min(size, width), min(size, height)
    return [Tile(x, y, tw, th) for y in ys for x in xs]


def crop(png: bytes, t: Tile) -> bytes:
    with Image.open(io.BytesIO(png)) as im:
        buf = io.BytesIO()
        im.convert("RGB").crop((t.x, t.y, t.x + t.w, t.y + t.h)).save(buf, "PNG")
        return buf.getvalue()


def overview(png: bytes, max_side: int) -> bytes:
    with Image.open(io.BytesIO(png)) as im:
        im = im.convert("RGB")
        scale = max_side / max(im.size)
        if scale < 1:
            im = im.resize((max(1, round(im.width * scale)), max(1, round(im.height * scale))), Image.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, "PNG")
        return buf.getvalue()


def remap_bbox(bbox: list[float], t: Tile, width: int, height: int) -> list[float]:
    """[x, y, w, h] normalised to the tile -> normalised to the full image. Values stay
    untrusted: the overlay validator still checks them afterwards."""
    x, y, w, h = bbox
    return [
        round((t.x + x * t.w) / width, 5), round((t.y + y * t.h) / height, 5),
        round(w * t.w / width, 5), round(h * t.h / height, 5),
    ]


def _dedupe_findings(items: list[dict]) -> list[dict]:
    kept: list[dict] = []
    for f in sorted(items, key=lambda f: -float(f.get("confidence", 0))):
        if all(iou(f["bbox"], k["bbox"]) < DEDUPE_IOU for k in kept):
            kept.append(f)
    return kept


def merge_triage(results: list[tuple[dict, Tile | None]], width: int, height: int) -> dict:
    """Merge per-call triage dicts. `Tile` is None for the overview (already full-image coords)."""
    merged: dict = {
        "schema_version": "1", "incident_id": "", "source_modalities": [], "iocs": [], "visual_findings": [],
        "hypotheses": [], "topology": {"nodes": [], "edges": [], "compromised": []},
        "blast_radius": {"assets": [], "edges": [], "isolation_plan": ""}, "severity": None,
        "recommended_actions": [], "claims": [],
    }
    findings: list[dict] = []
    iocs: dict[tuple[str, str], dict] = {}
    claim_key_to_id: dict[tuple[str, str], str] = {}
    hyp_seen: dict[str, str] = {}
    action_seen: set[tuple[str, str]] = set()
    nodes: dict[str, None] = {}
    edges: dict[tuple[str, str], None] = {}
    comp: dict[str, None] = {}

    for data, tile in results:
        for m in data.get("source_modalities", []):
            if m not in merged["source_modalities"]:
                merged["source_modalities"].append(m)
        for i in data.get("iocs", []):
            key = (i["type"], i["value"])
            if key not in iocs or i.get("confidence", 0) > iocs[key].get("confidence", 0):
                iocs[key] = i
        for f in data.get("visual_findings", []):
            bbox = remap_bbox(f["bbox"], tile, width, height) if tile and len(f.get("bbox", [])) == 4 else f["bbox"]
            findings.append({**f, "bbox": bbox})
        # claims: same (kind, needle) is one claim; remember the id mapping for actions
        id_map: dict[str, str] = {}
        for c in data.get("claims", []):
            key = (c["kind"], c["needle"].strip().lower())
            if key not in claim_key_to_id:
                claim_key_to_id[key] = f"c{len(claim_key_to_id) + 1}"
                merged["claims"].append({**c, "id": claim_key_to_id[key]})
            id_map[c["id"]] = claim_key_to_id[key]
        for h in data.get("hypotheses", []):
            key = h["summary"].strip().lower()
            if key not in hyp_seen:
                hyp_seen[key] = f"h{len(hyp_seen) + 1}"
                merged["hypotheses"].append({**h, "id": hyp_seen[key]})
        for a in data.get("recommended_actions", []):
            key = (a["type"], a["text"].strip().lower())
            if key not in action_seen:
                action_seen.add(key)
                merged["recommended_actions"].append(
                    {**a, "id": f"a{len(action_seen)}", "claim_ids": sorted({id_map.get(c, c) for c in a.get("claim_ids", [])})})
        topo = data.get("topology", {})
        nodes.update(dict.fromkeys(topo.get("nodes", [])))
        edges.update(dict.fromkeys(tuple(e) for e in topo.get("edges", [])))
        comp.update(dict.fromkeys(topo.get("compromised", [])))
        br = data.get("blast_radius", {})
        for a in br.get("assets", []):
            if a not in merged["blast_radius"]["assets"]:
                merged["blast_radius"]["assets"].append(a)
        if br.get("isolation_plan") and not merged["blast_radius"]["isolation_plan"]:
            merged["blast_radius"]["isolation_plan"] = br["isolation_plan"]

    merged["iocs"] = list(iocs.values())
    merged["visual_findings"] = _dedupe_findings(findings)
    merged["topology"] = {"nodes": list(nodes), "edges": [list(e) for e in edges], "compromised": list(comp)}
    return merged


def merge_meta(metas: list[dict], n_tiles: int) -> dict:
    usage: dict[str, int] = {}
    for m in metas:
        for k, v in (m.get("usage") or {}).items():
            if isinstance(v, (int, float)):
                usage[k] = usage.get(k, 0) + int(v)
    return {
        "model": metas[0].get("model", "") if metas else "",
        "request_ids": [m.get("request_id", "") for m in metas],
        "latency_s": round(sum(m.get("latency_s", 0) for m in metas), 2),
        "usage": usage, "tiled": True, "calls": len(metas), "tiles": n_tiles,
    }


def triage_with_tiling(client, text_blocks: list[str], image: bytes, *, max_side: int, tile_size: int,
                       overlap: float, max_tiles: int) -> tuple[dict, dict]:
    """Run the overview + tile calls through `client.triage(text_blocks, image)` and merge.
    Returns the plain single-call result when the image is small enough."""
    with Image.open(io.BytesIO(image)) as im:
        width, height = im.size
    if not needs_tiling(width, height, max_side):
        return client.triage(text_blocks, image)
    tiles = plan_tiles(width, height, tile_size, overlap, max_tiles)
    results: list[tuple[dict, Tile | None]] = []
    metas: list[dict] = []
    data, meta = client.triage(text_blocks, overview(image, max_side))
    results.append((data, None))
    metas.append(meta)
    for t in tiles:
        data, meta = client.triage([], crop(image, t))
        results.append((data, t))
        metas.append(meta)
    return merge_triage(results, width, height), merge_meta(metas, len(tiles))
