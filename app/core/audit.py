"""Append-only, hash-chained JSONL audit log. Each entry stores the SHA-256 of the previous
entry, so editing or removing a line breaks verification."""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _hash(prev: str, body: dict) -> str:
    raw = prev + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _entries(self) -> list[dict]:
        with self._lock:  # never read a half-written line while another request appends
            if not self.path.exists():
                return []
            return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def append(self, event: str, data: dict) -> dict:
        with self._lock:
            entries = self._entries()
            prev = entries[-1]["hash"] if entries else GENESIS
            body = {
                "seq": len(entries) + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "event": event,
                "data": data,
            }
            entry = {**body, "prev_hash": prev, "hash": _hash(prev, body)}
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
            return entry

    def verify(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_seq)."""
        prev = GENESIS
        for entry in self._entries():
            body = {k: entry[k] for k in ("seq", "ts", "event", "data")}
            if entry.get("prev_hash") != prev or entry.get("hash") != _hash(prev, body):
                return False, entry.get("seq")
            prev = entry["hash"]
        return True, None

    def for_incident(self, incident_id: str) -> list[dict]:
        return [e for e in self._entries() if e["data"].get("incident_id") == incident_id]
