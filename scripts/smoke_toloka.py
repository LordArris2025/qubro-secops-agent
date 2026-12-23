"""Read the latest Toloka run for TOLOKA_PIPELINE_ID. Read-only: spends nothing, never prints the key."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.clients.toloka import TolokaClient, TolokaError  # noqa: E402
from app.config import load_settings  # noqa: E402

try:
    print(json.dumps(TolokaClient(load_settings()).latest_review(), indent=2))
except TolokaError as exc:
    print(f"FAIL: {exc}")
    sys.exit(1)
