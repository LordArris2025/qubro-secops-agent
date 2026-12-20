"""Replay mode: serve recorded (or synthetic placeholder) model and Tavily responses, keyed by
the evidence fingerprint, so the full pipeline runs with no API keys."""
from __future__ import annotations

import json
from pathlib import Path


class ReplayMiss(Exception):
    pass


class ReplayPlayer:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self._index: dict[str, dict] | None = None

    def _load(self) -> dict[str, dict]:
        if self._index is None:
            index: dict[str, dict] = {}
            if self.directory.exists():
                for path in sorted(self.directory.glob("*.json")):
                    entry = json.loads(path.read_text(encoding="utf-8"))
                    if "evidence_sha256" in entry:
                        index[entry["evidence_sha256"]] = entry
            self._index = index
        return self._index

    def get(self, fingerprint: str) -> dict:
        entry = self._load().get(fingerprint)
        if entry is None:
            raise ReplayMiss(
                "no replay entry for this evidence; use a bundled fixture, or set REPLAY_MODE=false and provide API keys"
            )
        return entry

    def triage(self, fingerprint: str) -> tuple[dict, dict]:
        entry = self.get(fingerprint)
        return entry["triage"], entry.get("meta", {})

    def ground(self, fingerprint: str, claim_id: str) -> list[dict]:
        return self.get(fingerprint).get("tavily", {}).get(claim_id, [])
