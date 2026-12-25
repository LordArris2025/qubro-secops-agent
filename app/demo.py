"""Guard rails for a public, login-free demo (PUBLIC_DEMO=true): a daily cap on live runs, a cache of source
lookups, and a record of whether live mode currently works. State is in memory and resets on restart."""
from __future__ import annotations

import threading
from datetime import datetime, timezone

LIMIT_REASON = "today's live-run limit is used up"
ERROR_REASON = "a live service is not available right now"


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


class DemoGuard:
    def __init__(self, daily_limit: int, today=_today):
        self.daily_limit = daily_limit
        self._today = today
        self._lock = threading.Lock()
        self._day = today()
        self._used = 0
        self.last_run_failed = False
        self.source_cache: dict[tuple[str, str], list[dict]] = {}

    def _roll(self) -> None:
        if self._today() != self._day:
            self._day, self._used = self._today(), 0

    @property
    def used(self) -> int:
        with self._lock:
            self._roll()
            return self._used

    def reserve(self) -> bool:
        """Take one live run from today's allowance. A run that then fails still counts: it may have cost money."""
        with self._lock:
            self._roll()
            if self._used >= self.daily_limit:
                return False
            self._used += 1
            return True


class CachedSources:
    """Wraps the Tavily client for one request. Only successful lookups are cached. `failed` tells the caller
    that a lookup raised, because the pipeline itself only turns that into a warning."""

    def __init__(self, client, cache: dict, fingerprint: str):
        self.client, self.cache, self.fingerprint = client, cache, fingerprint
        self.failed = False

    def ground(self, needle: str, claim_text: str) -> list[dict]:
        key = (self.fingerprint, needle.strip().lower())
        if key not in self.cache:
            try:
                self.cache[key] = self.client.ground(needle, claim_text)
            except Exception:
                self.failed = True
                raise
        return self.cache[key]
