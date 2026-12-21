"""Live smoke test for the Tavily client. Uses YOUR key from .env (never printed).

    python scripts/smoke_tavily.py

Grounds one real, public CVE (Log4Shell, CVE-2021-44228) and runs the result through the same
deterministic Citation Verifier the pipeline uses. Costs about 2 Tavily API calls.
Exit code 0 = verified from an allowlisted source; 1 = anything else.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.clients.tavily import TavilyClient, TavilyError  # noqa: E402
from app.config import load_settings  # noqa: E402
from app.core.verifier import host_allowed, verify_claim  # noqa: E402
from app.schemas import Claim  # noqa: E402


def main() -> int:
    s = load_settings().model_copy(update={"replay_mode": False})
    if not s.tavily_api_key:
        print("TAVILY_API_KEY is empty. Put your key in .env (it is gitignored) and run again.")
        return 1
    try:
        sources = TavilyClient(s).ground("CVE-2021-44228", "Apache Log4j2 JNDI remote code execution Log4Shell")
    except TavilyError as exc:
        print(f"FAIL: {exc}")
        return 1
    print(f"sources returned: {len(sources)}")
    for src in sources:
        trusted = "trusted" if host_allowed(src["url"], s.effective_citation_domains()) else "NOT trusted"
        print(f"  {src['url']}  ({len(src['text'])} chars, {trusted})")
    claim = Claim(id="c1", text="Log4Shell is CVE-2021-44228", kind="cve", needle="CVE-2021-44228")
    verdict = verify_claim(claim, sources, s.effective_citation_domains())
    print(f"verifier verdict: {verdict.verdict}  citation: {verdict.citation.url}")
    return 0 if verdict.verdict == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
