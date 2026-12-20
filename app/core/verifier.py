"""Citation Verifier. Deterministic, no LLM.

A claim is `verified` only if its exact identifier (CVE id, fixed version or patch string)
appears in text extracted from a source on an allowlisted domain. Found only on a
non-allowlisted domain: `partial`. Not found anywhere: `unverified`.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.schemas import Citation, Claim


def _needle_pattern(needle: str) -> re.Pattern[str] | None:
    """Case-insensitive pattern for an exact identifier. Separators inside the needle
    (space, '-', '_') may vary in the source. The match must not be glued to other
    alphanumerics, and a version like 2.4.1 must not match inside 2.4.10 or 2.4.1.5."""
    parts = [re.escape(p) for p in re.split(r"[\s_\-]+", needle.strip()) if p]
    if not parts:
        return None
    body = r"[\s_\-]*".join(parts)
    return re.compile(r"(?<![0-9a-z])" + body + r"(?![0-9a-z]|\.[0-9])", re.IGNORECASE)


def _contains(haystack: str, needle: str) -> bool:
    pattern = _needle_pattern(needle)
    return pattern is not None and pattern.search(haystack) is not None


def host_allowed(url: str, domains: list[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def verify_claim(claim: Claim, sources: list[dict], domains: list[str]) -> Claim:
    needle = claim.needle
    best_url: str | None = None
    verdict = "unverified"
    for src in sources:
        if _contains(src.get("text", ""), needle):
            if host_allowed(src.get("url", ""), domains):
                best_url, verdict = src["url"], "verified"
                break
            if verdict != "partial":
                best_url, verdict = src.get("url"), "partial"
    citation = Citation(url=best_url, retrieved_at=datetime.now(timezone.utc).isoformat(timespec="seconds")) if best_url else Citation()
    return claim.model_copy(update={"verdict": verdict, "citation": citation})


def verify_claims(claims: list[Claim], sources_by_claim: dict[str, list[dict]], domains: list[str]) -> list[Claim]:
    return [verify_claim(c, sources_by_claim.get(c.id, []), domains) for c in claims]
