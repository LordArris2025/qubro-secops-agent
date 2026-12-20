"""Tavily Search + Extract client.

STATUS: written against Tavily's documented REST shape (POST /search, POST /extract), NOT yet
tested live. Confirm request and response fields against the current Tavily docs on first use.
"""
from __future__ import annotations

import httpx

from app.config import Settings

BASE = "https://api.tavily.com"


class TavilyError(Exception):
    pass


class TavilyClient:
    def __init__(self, settings: Settings, timeout: float = 30.0):
        if not settings.tavily_api_key:
            raise TavilyError("TAVILY_API_KEY must be set for live mode")
        self.s = settings
        self.timeout = timeout
        self.calls = 0

    def _post(self, path: str, body: dict) -> dict:
        if self.calls >= self.s.max_tavily_calls * 2:
            raise TavilyError("per-incident Tavily call cap reached")
        self.calls += 1
        headers = {"Authorization": f"Bearer {self.s.tavily_api_key}"}
        try:
            r = httpx.post(BASE + path, json=body, headers=headers, timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except httpx.HTTPError as exc:
            raise TavilyError(f"Tavily {path} failed: {type(exc).__name__}") from exc

    def ground(self, needle: str, claim_text: str) -> list[dict]:
        """Search for the claim, then extract the top allowlisted URLs. Returns [{url, text}]."""
        search = self._post("/search", {
            "query": f"{needle} {claim_text}"[:300],
            "max_results": 5,
            "include_domains": self.s.effective_citation_domains(),
        })
        urls = [item["url"] for item in search.get("results", [])][:3]
        if not urls:
            return []
        extract = self._post("/extract", {"urls": urls})
        return [{"url": item["url"], "text": item.get("raw_content", "")} for item in extract.get("results", [])]
