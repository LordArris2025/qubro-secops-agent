"""Record real (already redacted) model and Tavily responses so they can be replayed later."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def record(directory: Path, case_id: str, fingerprint: str, triage: dict, tavily: dict, model_meta: dict) -> Path:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    entry = {
        "evidence_sha256": fingerprint,
        "meta": {
            "provenance": "recorded",
            "captured": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **model_meta,
        },
        "triage": triage,
        "tavily": tavily,
    }
    path = directory / f"{case_id}.json"
    path.write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
