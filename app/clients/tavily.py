"""Tavily Search + Extract client.

Request/response shapes follow Tavily's published OpenAPI spec (checked Dec 2026):
  POST https://api.tavily.com/search   Bearer auth; body {query, max_results, include_domains, search_depth}
       -> results[{url, title, content, score}]
  POST https://api.tavily.com/extract  Bearer auth; body {urls (1-20), extract_depth, format, timeout}
       -> results[{url, raw_content}], failed_results[{url, error}]   (check failed_results even on 200)
  Errors: 401 bad key, 429 rate limit (Retry-After), 432/433 plan or pay-as-you-go limit, 5xx server.

STATUS: matches the spec but NOT yet run against the live service from this project. Run
`python scripts/smoke_tavily.py` once with your own key (see docs/live-integration-notes.md).

Everything returned here is UNTRUSTED web text. It is only ever substring-matched by the
deterministic Citation Verifier; it is never given to a language model.
"""
from __future__ import annotations

import time

import httpx

from app.config import Settings
from app.core.verifier import entry_hosts, host_allowed

BASE = "https://api.tavily.com"
MAX_URLS_EXTRACT = 3
MAX_TEXT_CHARS = 200_000
MAX_RETRY_AFTER_S = 5.0


class TavilyError(Exception):
    pass


class TavilyClient:
    def __init__(self, settings: Settings, timeout: float = 30.0, transport: httpx.BaseTransport | None = None,
                 sleep=time.sleep):
        if not settings.tavily_api_key:
            raise TavilyError("TAVILY_API_KEY must be set for live mode")
        self.s = settings
        self.timeout = timeout
        self.calls = 0
        self._http = httpx.Client(transport=transport, timeout=timeout)
        self._sleep = sleep

    def _post(self, path: str, body: dict) -> dict:
        """One logical call. Retries once on 429 (honouring a short Retry-After) and once on 5xx.
        432/433 (usage limits) and 401 are never retried. Error text never includes the key."""
        if self.calls >= self.s.max_tavily_calls * 2:
            raise TavilyError("per-incident Tavily call cap reached")
        headers = {"Authorization": f"Bearer {self.s.tavily_api_key}"}
        for attempt in range(2):
            self.calls += 1
            try:
                r = self._http.post(BASE + path, json=body, headers=headers)
            except httpx.HTTPError as exc:
                raise TavilyError(f"Tavily {path} unreachable: {type(exc).__name__}") from exc
            code = r.status_code
            if code == 200:
                try:
                    return r.json()
                except ValueError as exc:
                    raise TavilyError(f"Tavily {path} returned non-JSON") from exc
            if code == 401:
                raise TavilyError("Tavily rejected the API key (401)")
            if code in (432, 433):
                raise TavilyError(f"Tavily usage limit reached ({code}); check your plan")
            if code == 429 and attempt == 0:
                try:
                    wait = float(r.headers.get("Retry-After", "1"))
                except ValueError:
                    wait = 1.0
                self._sleep(min(max(wait, 0.0), MAX_RETRY_AFTER_S))
                continue
            if code >= 500 and attempt == 0:
                self._sleep(1.0)
                continue
            raise TavilyError(f"Tavily {path} failed with HTTP {code}")
        raise TavilyError(f"Tavily {path} failed after retry")

    def ground(self, needle: str, claim_text: str) -> list[dict]:
        """Search for the claim, extract the top allowlisted URLs and return [{url, text}].
        A URL whose extraction failed falls back to the search snippet from that same URL, so
        the evidence is always text retrieved from the cited page."""
        domains = self.s.effective_citation_domains()
        search = self._post("/search", {
            "query": f"{needle} {claim_text}"[:300],
            "max_results": 10,  # same credit cost as 5; room for advisory pages among off-topic hits on shared hosts
            "include_domains": entry_hosts(domains),  # Tavily takes hosts only; paths are enforced below
            "search_depth": "basic",
        })
        hits: dict[str, str] = {}
        for item in search.get("results", []):
            url = item.get("url", "")
            # Defence in depth: only allowlisted https hosts are fetched or cited.
            if host_allowed(url, domains) and url not in hits:  # https + host + path rules
                hits[url] = str(item.get("content") or "")
        urls = list(hits)[:MAX_URLS_EXTRACT]
        if not urls:
            return []
        out: dict[str, str] = {}
        try:
            extract = self._post("/extract", {"urls": urls, "extract_depth": "basic", "format": "text"})
            for item in extract.get("results", []):
                url = item.get("url", "")
                if url in hits and item.get("raw_content"):
                    out[url] = str(item["raw_content"])[:MAX_TEXT_CHARS]
        except TavilyError:
            pass  # extraction is best effort; the search snippet from the same URL is still allowlisted evidence
        return [{"url": u, "text": out.get(u) or hits[u]} for u in urls if out.get(u) or hits[u]]
