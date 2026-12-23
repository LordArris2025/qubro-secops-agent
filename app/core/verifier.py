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


CVE_ID = re.compile(r"CVE[\s_\-]*\d{4}[\s_\-]*\d{4,7}", re.IGNORECASE)


def _contains(haystack: str, needle: str) -> bool:
    pattern = _needle_pattern(needle)
    return pattern is not None and pattern.search(haystack) is not None


def entry_host(entry: str) -> str:
    """Host part of an allowlist entry ("github.com/advisories/" -> "github.com")."""
    return entry.split("/", 1)[0].lower()


def entry_hosts(entries: list[str]) -> list[str]:
    """Unique hosts, for APIs that only take domains (Tavily include_domains)."""
    return list(dict.fromkeys(entry_host(e) for e in entries))


def _path_matches(url_segments: list[str], pattern: str) -> bool:
    want = [seg for seg in pattern.strip("/").split("/") if seg]
    return len(url_segments) >= len(want) and all(w == "*" or w == u for w, u in zip(want, url_segments, strict=False))


def host_allowed(url: str, entries: list[str]) -> bool:
    """True if `url` is https on an allowed host. An entry is a bare domain ("nvd.nist.gov", which
    also allows its subdomains and any path) or a domain plus path prefix ("github.com/advisories/",
    "github.com/*/*/security/advisories/", where * is exactly one path segment). Path-limited entries
    match the host exactly, so a path rule on github.com never opens up gist.github.com or any repo."""
    try:
        u = urlparse(url)
        port = u.port
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host or port not in (None, 443):
        return False
    segments = [seg.lower() for seg in u.path.split("/") if seg]
    if any(seg in (".", "..") for seg in segments) or "%2e" in u.path.lower() or "%2f" in u.path.lower():
        return False  # no path tricks
    for entry in entries:
        e = entry.lower()
        if "/" not in e:
            if host == e or host.endswith("." + e):
                return True
        elif host == entry_host(e) and _path_matches(segments, e.split("/", 1)[1]):
            return True
    return False


def verify_claim(claim: Claim, sources: list[dict], domains: list[str]) -> Claim:
    needle = claim.needle
    best_url: str | None = None
    verdict = "unverified"
    # A "cve" claim must be checked on a CVE id, never on a bare version number. A fixed-version or
    # patch claim that names a CVE needs that CVE in the same source, so an unrelated page that merely
    # contains the same version number cannot verify it.
    if claim.kind == "cve" and not CVE_ID.fullmatch(needle.strip()):
        sources = []
    # A fixed-version or patch claim that names no CVE cannot be tied to a vulnerability: many unrelated
    # pages contain "2.4.1". It can reach "partial" at most, so it never enters the action payload.
    named = CVE_ID.findall(claim.text)
    anchored = claim.kind == "cve" or bool(named) or bool(CVE_ID.fullmatch(needle.strip()))
    required = [needle, *named]
    for src in sources:
        if all(_contains(src.get("text", ""), r) for r in required):
            if anchored and host_allowed(src.get("url", ""), domains):
                best_url, verdict = src["url"], "verified"
                break
            if verdict != "partial":
                best_url, verdict = src.get("url"), "partial"
    citation = Citation(url=best_url, retrieved_at=datetime.now(timezone.utc).isoformat(timespec="seconds")) if best_url else Citation()
    return claim.model_copy(update={"verdict": verdict, "citation": citation})


def verify_claims(claims: list[Claim], sources_by_claim: dict[str, list[dict]], domains: list[str]) -> list[Claim]:
    return [verify_claim(c, sources_by_claim.get(c.id, []), domains) for c in claims]
