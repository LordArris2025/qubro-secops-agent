import json

import httpx
import pytest

from app.clients.tavily import TavilyClient, TavilyError
from app.core.verifier import verify_claim
from app.schemas import Claim

KEY = "tvly-test-key-0123456789abcdef"
NVD = "https://nvd.nist.gov/vuln/detail/CVE-2099-1001"


def client(settings, handler, **upd):
    s = settings.model_copy(update={"replay_mode": False, "tavily_api_key": KEY, **upd})
    return TavilyClient(s, transport=httpx.MockTransport(handler), sleep=lambda _: None)


def ok(request, search=None, extract=None):
    body = json.loads(request.content)
    if request.url.path == "/search":
        return httpx.Response(200, json=search if search is not None else {"results": [{"url": NVD, "content": "snippet CVE-2099-1001", "title": "t", "score": 0.9}]})
    return httpx.Response(200, json=extract if extract is not None else {"results": [{"url": body["urls"][0], "raw_content": "CVE-2099-1001 fixed in 2.4.1"}], "failed_results": []})


def test_request_shape_matches_the_published_spec(settings):
    seen = []

    def handler(req):
        seen.append((req.url.path, req.headers["authorization"], json.loads(req.content)))
        return ok(req)
    out = client(settings, handler).ground("CVE-2099-1001", "affects firmware before 2.4.1")
    (p1, a1, b1), (p2, a2, b2) = seen
    assert (p1, p2) == ("/search", "/extract") and a1 == a2 == f"Bearer {KEY}"
    assert b1["max_results"] == 10 and b1["search_depth"] == "basic" and "nvd.nist.gov" in b1["include_domains"]
    assert "replay.invalid" not in b1["include_domains"]  # synthetic domain only exists in replay mode
    assert b1["query"].startswith("CVE-2099-1001") and len(b1["query"]) <= 300
    assert b2 == {"urls": [NVD], "extract_depth": "basic", "format": "text"}
    assert out == [{"url": NVD, "text": "CVE-2099-1001 fixed in 2.4.1"}]


def test_grounding_result_feeds_the_verifier(settings):
    out = client(settings, ok).ground("2.4.1", "fixed in 2.4.1")
    c = Claim(id="c1", text="CVE-2099-1001 is fixed in 2.4.1", kind="fixed_version", needle="2.4.1")
    assert verify_claim(c, out, settings.effective_citation_domains()).verdict == "verified"


def test_non_allowlisted_and_non_https_urls_are_never_extracted(settings):
    search = {"results": [{"url": "https://evil.example.invalid/x", "content": "CVE-2099-1001"},
                          {"url": "http://nvd.nist.gov/insecure", "content": "CVE-2099-1001"},
                          {"url": "https://nvd.nist.gov.evil.invalid/x", "content": "CVE-2099-1001"}]}
    calls = []

    def handler(req):
        calls.append(req.url.path)
        return ok(req, search=search)
    assert client(settings, handler).ground("CVE-2099-1001", "t") == []
    assert calls == ["/search"]  # nothing to extract, so no second (billed) call


def test_failed_extraction_falls_back_to_the_search_snippet_of_the_same_url(settings):
    def handler(req):
        return ok(req, extract={"results": [], "failed_results": [{"url": NVD, "error": "timeout"}]})
    assert client(settings, handler).ground("CVE-2099-1001", "t") == [{"url": NVD, "text": "snippet CVE-2099-1001"}]


def test_extract_http_error_still_returns_snippets(settings):
    def handler(req):
        return ok(req) if req.url.path == "/search" else httpx.Response(500)
    out = client(settings, handler).ground("CVE-2099-1001", "t")
    assert out and out[0]["text"] == "snippet CVE-2099-1001"


def test_429_is_retried_once_honouring_a_capped_retry_after(settings):
    waits, n = [], {"n": 0}

    def handler(req):
        n["n"] += 1
        if n["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "999"})
        return ok(req)
    s = settings.model_copy(update={"replay_mode": False, "tavily_api_key": KEY})
    c = TavilyClient(s, transport=httpx.MockTransport(handler), sleep=waits.append)
    assert c.ground("CVE-2099-1001", "t")
    assert waits[0] == 5.0  # capped, never sleeps 999 s


@pytest.mark.parametrize("code,needle", [(401, "rejected the API key"), (432, "usage limit"), (433, "usage limit"), (400, "HTTP 400"), (422, "HTTP 422")])
def test_non_retryable_errors_fail_fast_with_clear_text(settings, code, needle):
    n = {"n": 0}

    def handler(req):
        n["n"] += 1
        return httpx.Response(code)
    with pytest.raises(TavilyError, match=needle) as e:
        client(settings, handler).ground("CVE-2099-1001", "t")
    assert n["n"] == 1 and KEY not in str(e.value)


def test_persistent_5xx_gives_up_after_one_retry(settings):
    n = {"n": 0}

    def handler(req):
        n["n"] += 1
        return httpx.Response(503)
    with pytest.raises(TavilyError):
        client(settings, handler).ground("CVE-2099-1001", "t")
    assert n["n"] == 2


def test_network_error_never_leaks_the_key(settings):
    def handler(req):
        raise httpx.ConnectError(f"boom {KEY}")
    with pytest.raises(TavilyError) as e:
        client(settings, handler).ground("CVE-2099-1001", "t")
    assert KEY not in str(e.value) and "ConnectError" in str(e.value)


def test_per_incident_call_cap(settings):
    c = client(settings, ok, max_tavily_calls=1)  # cap = 2 HTTP calls = one grounding
    c.ground("CVE-2099-1001", "t")
    with pytest.raises(TavilyError, match="cap"):
        c.ground("CVE-2099-1001", "t")


def test_oversized_extract_is_truncated(settings):
    def handler(req):
        return ok(req, extract={"results": [{"url": NVD, "raw_content": "A" * 500_000}]})
    assert len(client(settings, handler).ground("x", "t")[0]["text"]) == 200_000
