"""Live smoke test for the Nebius Token Factory client. Uses YOUR key from .env (never printed).

    python scripts/smoke_nebius.py

Sends ONE synthetic fixture (f01: dashboard screenshot + alert log), redacted locally first, to the
model named in NEBIUS_MODEL and checks the answer against the triage schema. Costs one model call
(more if the client has to retry or repair). The parsed answer is saved to data/ (gitignored).
Exit code 0 = schema-valid answer; 1 = anything else.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.clients.nebius import NebiusClient, NebiusError  # noqa: E402
from app.config import Settings, load_settings  # noqa: E402
from app.core.overlay import validate_boxes  # noqa: E402
from app.ingest.redactor import redact_image, redact_text  # noqa: E402
from app.ingest.validator import validate_upload  # noqa: E402
from app.schemas import TriageResult  # noqa: E402

CASE = "f01-gateway-beacon"


def run(s: Settings) -> int:
    try:
        client = NebiusClient(s)
    except NebiusError as exc:
        print(f"FAIL: {exc}")
        return 1

    case = s.fixtures_dir / "cases" / CASE
    ip_map: dict[str, str] = {}
    texts: list[str] = []
    image: bytes | None = None
    for path in sorted(case.iterdir()):
        if path.name == "truth.json":
            continue
        e = validate_upload(path.name, path.read_bytes())
        if e.kind == "text":
            texts.append(f"[{e.name}]\n{redact_text(e.data.decode('utf-8'), s.redact_ips, ip_map).text}")
        else:
            image, status, counts = redact_image(e.data, s.redact_ips)
            if status == "ocr_unavailable":
                print("FAIL: OCR is unavailable, so the image cannot be redacted. Nothing was sent. Install tesseract.")
                return 1
            print(f"image redaction: {status} {counts}")

    print(f"model: {s.nebius_model}")
    try:
        data, meta = client.triage(texts, image)
    except NebiusError as exc:
        print(f"FAIL: {exc}")
        if exc.raw:
            s.data_dir.mkdir(parents=True, exist_ok=True)
            raw = s.data_dir / "smoke_nebius_f01_raw.txt"
            raw.write_text(exc.raw, encoding="utf-8")
            print(f"usage: {exc.meta.get('usage')}")
            print(f"model answer saved: {raw}")
        return 1
    result = TriageResult.model_validate(data)
    boxes, dropped = validate_boxes(result.visual_findings)

    print(f"schema: valid   latency: {meta['latency_s']} s   request id: {meta['request_id']}")
    print(f"usage: {meta['usage']}")
    print(f"IOCs: {len(result.iocs)}   boxes: {len(boxes)} valid, {len(dropped)} dropped   claims: {len(result.claims)}")
    for ioc in result.iocs:
        print(f"  ioc {ioc.type}: {ioc.value}")
    for box in boxes:
        print(f"  box [x, y, w, h] {box['bbox']}  {box['description'][:60]}")
    for box in dropped:
        print(f"  box DROPPED ({box['reason']}) {box['bbox']}")
    for claim in result.claims:
        print(f"  claim {claim.kind}: {claim.needle}  (not verified here)")

    s.data_dir.mkdir(parents=True, exist_ok=True)
    out = s.data_dir / "smoke_nebius_f01.json"
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"saved: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run(load_settings().model_copy(update={"replay_mode": False})))
