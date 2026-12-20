import io

import pytest
from PIL import Image

from app.core import tiling
from app.core.overlay import box_problem


def png(w, h):
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (10, 20, 30)).save(buf, "PNG")
    return buf.getvalue()


def covered(tiles, w, h):
    xs = {(t.x, t.x + t.w) for t in tiles}
    ys = {(t.y, t.y + t.h) for t in tiles}
    return (min(a for a, _ in xs) == 0 and max(b for _, b in xs) == w and
            min(a for a, _ in ys) == 0 and max(b for _, b in ys) == h)


@pytest.mark.parametrize("w,h", [(3200, 1800), (4096, 4096), (2100, 900), (5000, 700)])
def test_plan_covers_image_and_respects_cap(w, h):
    tiles = tiling.plan_tiles(w, h, 1280, 0.15, 6)
    assert 1 <= len(tiles) <= 6
    assert covered(tiles, w, h)
    for t in tiles:
        assert t.x >= 0 and t.y >= 0 and t.x + t.w <= w and t.y + t.h <= h


def test_neighbouring_tiles_overlap():
    tiles = tiling.plan_tiles(3200, 1000, 1280, 0.15, 12)
    row = sorted(tiles, key=lambda t: t.x)
    for a, b in zip(row, row[1:], strict=False):
        assert b.x < a.x + a.w  # overlap, so an object on a seam is whole in one tile


def test_small_image_is_not_tiled():
    assert not tiling.needs_tiling(1000, 560, 2048)
    assert tiling.needs_tiling(3200, 1800, 2048)


def test_remap_bbox_to_full_image():
    t = tiling.Tile(1000, 500, 1000, 500)
    # box in the tile's top-left quarter -> (1000..1250, 500..625) of a 2000x1000 image
    out = tiling.remap_bbox([0.0, 0.0, 0.25, 0.25], t, 2000, 1000)
    assert out == [0.5, 0.5, 0.125, 0.125]
    assert box_problem(out) is None


def tri(iocs=(), findings=(), claims=(), actions=(), nodes=(), edges=(), comp=()):
    return {"source_modalities": ["screenshot"], "iocs": list(iocs), "visual_findings": list(findings),
            "hypotheses": [], "topology": {"nodes": list(nodes), "edges": list(edges), "compromised": list(comp)},
            "blast_radius": {"assets": [], "edges": [], "isolation_plan": ""}, "recommended_actions": list(actions),
            "claims": list(claims)}


def test_merge_dedupes_overlapping_boxes_keeps_best():
    t1, t2 = tiling.Tile(0, 0, 1280, 1280), tiling.Tile(1088, 0, 1280, 1280)
    # same object seen by two overlapping tiles at slightly different coords
    a = tri(findings=[{"description": "spike", "bbox": [0.9, 0.2, 0.1, 0.1], "confidence": 0.7}])
    box_in_t2 = [(1280 * 0.9 - 1088) / 1280, 0.2, 0.1, 0.1]
    b = tri(findings=[{"description": "spike", "bbox": box_in_t2, "confidence": 0.9}])
    out = tiling.merge_triage([(a, t1), (b, t2)], 2368, 1280)
    assert len(out["visual_findings"]) == 1
    assert out["visual_findings"][0]["confidence"] == 0.9


def test_merge_keeps_distinct_boxes_and_dedupes_iocs_claims_actions():
    c = lambda i: {"id": i, "text": "x", "kind": "cve", "needle": "CVE-2099-1001", "citation": {}, "verdict": "unverified"}  # noqa: E731
    act = lambda i, cid: {"id": i, "type": "patch", "text": "Upgrade", "claim_ids": [cid], "requires_approval": True}  # noqa: E731
    ioc = lambda conf: {"type": "ip", "value": "IP_1", "evidence_ref": "", "confidence": conf}  # noqa: E731
    a = tri(iocs=[ioc(0.6)], claims=[c("c1")], actions=[act("a1", "c1")],
            findings=[{"description": "p", "bbox": [0.1, 0.1, 0.1, 0.1], "confidence": 0.8}])
    b = tri(iocs=[ioc(0.9)], claims=[c("c7")], actions=[act("a9", "c7")],
            findings=[{"description": "q", "bbox": [0.1, 0.1, 0.1, 0.1], "confidence": 0.8}])
    out = tiling.merge_triage([(a, None), (b, tiling.Tile(1000, 1000, 1000, 1000))], 2000, 2000)
    assert len(out["iocs"]) == 1 and out["iocs"][0]["confidence"] == 0.9
    assert [x["id"] for x in out["claims"]] == ["c1"]
    assert len(out["recommended_actions"]) == 1 and out["recommended_actions"][0]["claim_ids"] == ["c1"]
    assert len(out["visual_findings"]) == 2  # same coords in different frames are different places


def test_merge_topology_union():
    a = tri(nodes=["a", "b"], edges=[("a", "b")], comp=["a"])
    b = tri(nodes=["b", "c"], edges=[("b", "c"), ("a", "b")])
    out = tiling.merge_triage([(a, None), (b, None)], 100, 100)
    assert out["topology"]["nodes"] == ["a", "b", "c"]
    assert len(out["topology"]["edges"]) == 2 and out["topology"]["compromised"] == ["a"]


class FakeClient:
    def __init__(self):
        self.calls = []

    def triage(self, text_blocks, image):
        with Image.open(io.BytesIO(image)) as im:
            self.calls.append((list(text_blocks), im.size))
        return tri(), {"model": "fake", "request_id": f"r{len(self.calls)}", "latency_s": 1.0, "usage": {"total_tokens": 10}}


def test_triage_with_tiling_calls_and_text_only_in_overview():
    fc = FakeClient()
    data, meta = tiling.triage_with_tiling(fc, ["[log]\nsecret-free text"], png(3200, 1800),
                                           max_side=2048, tile_size=1280, overlap=0.15, max_tiles=6)
    assert meta["tiled"] and meta["calls"] == 1 + meta["tiles"] <= 7
    assert fc.calls[0][0] == ["[log]\nsecret-free text"] and max(fc.calls[0][1]) == 2048
    assert all(c[0] == [] for c in fc.calls[1:])  # text is sent once, not per tile
    assert meta["usage"]["total_tokens"] == 10 * meta["calls"]
    assert "iocs" in data


def test_small_image_single_call_untouched():
    fc = FakeClient()
    _, meta = tiling.triage_with_tiling(fc, ["t"], png(1000, 560), max_side=2048, tile_size=1280, overlap=0.15, max_tiles=6)
    assert len(fc.calls) == 1 and "tiled" not in meta


def test_pipeline_live_mode_uses_tiling_for_large_image(settings, audit):
    from conftest import CASES

    from app.ingest.validator import validate_upload
    from app.pipeline import run_pipeline

    raw = [("wall.png", (CASES / "f17-large-wall-display" / "wall.png").read_bytes()), ("fw.log", b"2027-01-30T02:10:40Z fw kernel: ok\n")]
    fc = FakeClient()
    live = settings.model_copy(update={"replay_mode": False, "allow_unredacted_images": True, "tile_max_side": 2048})
    res = run_pipeline([validate_upload(*r) for r in raw], raw, live, audit, nebius=fc)
    assert res.model_meta["tiled"] and len(fc.calls) == res.model_meta["calls"] > 1
    assert any("overview" in w for w in res.warnings)
