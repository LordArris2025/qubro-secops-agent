import pytest

from app.clients.tavily import TavilyClient
from app.config import DEFAULT_CITATION_DOMAINS, load_settings
from app.core.verifier import entry_hosts, host_allowed, verify_claim
from app.schemas import Claim

D = DEFAULT_CITATION_DOMAINS


@pytest.mark.parametrize("url", [
    "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "https://www.cve.org/CVERecord?id=2021-44228", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", "https://github.com/apache/logging-log4j2/security/advisories/GHSA-jfh8-c2jp-5v3q",
    "https://GitHub.com/Advisories/GHSA-x",
])
def test_official_sources_are_allowed(url):
    assert host_allowed(url, D)


@pytest.mark.parametrize("url", [
    "https://github.com/kubearmor/log4j-CVE-2021-44228",              # ordinary repository
    "https://github.com/DrHaitham/Log4Shell-CVE-2021-44228",
    "https://github.com/someone/repo/issues/1", "https://github.com/someone/repo/blob/main/security/advisories/x.md",
    "https://github.com/advisories-fake/x", "https://github.com/apache/logging-log4j2/security/policy",
    "https://gist.github.com/advisories/x", "https://raw.githubusercontent.com/advisories/x",
    "https://github.com/a/b/c/security/advisories/x",                  # one segment too many before /security
    "http://nvd.nist.gov/insecure", "https://nvd.nist.gov:8443/x", "ftp://nvd.nist.gov/x",
    "https://nvd.nist.gov.evil.invalid/x", "https://evilnvd.nist.gov.example/x", "https://nvd.nist.gov@evil.invalid/x",
    "https://github.com/advisories/../someone/repo", "https://github.com/advisories/%2e%2e/someone/repo",
    "https://github.com/advisories%2F../x", "not a url", "",
])
def test_everything_else_is_refused(url):
    assert not host_allowed(url, D)


def test_default_list_has_no_bare_github_com():
    assert "github.com" not in D and all(e.lower() != "github.com" for e in D)


def test_a_random_repo_page_no_longer_verifies_a_claim():
    claim = Claim(id="c1", text="x", kind="cve", needle="CVE-2021-44228")
    repo = {"url": "https://github.com/kubearmor/log4j-CVE-2021-44228", "text": "PoC for CVE-2021-44228"}
    official = {"url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", "text": "CVE-2021-44228"}
    assert verify_claim(claim, [repo], D).verdict == "partial"   # text matches but the source is not trusted
    assert verify_claim(claim, [repo, official], D).verdict == "verified"


def test_path_rules_are_exact_about_wildcards():
    assert host_allowed("https://example.org/a/x/b/y", ["example.org/a/*/b/"])
    assert not host_allowed("https://example.org/a/b/y", ["example.org/a/*/b/"])  # * must match one segment
    assert not host_allowed("https://example.org/a//b/y", ["example.org/a/*/b/"])  # empty segment is not a segment


def test_entry_hosts_gives_domains_only():
    hosts = entry_hosts(D)
    assert "github.com" in hosts and hosts.count("github.com") == 1 and all("/" not in h for h in hosts)


def test_tavily_sends_hosts_only_and_drops_non_advisory_github_urls(settings):
    import json

    import httpx
    seen = []
    repo, adv = "https://github.com/kubearmor/log4j-CVE-2021-44228", "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"

    def handler(req):
        body = json.loads(req.content)
        seen.append((req.url.path, body))
        if req.url.path == "/search":
            return httpx.Response(200, json={"results": [{"url": repo, "content": "CVE-2021-44228"}, {"url": adv, "content": "CVE-2021-44228"}]})
        return httpx.Response(200, json={"results": [{"url": u, "raw_content": "CVE-2021-44228"} for u in body["urls"]]})
    s = load_settings(use_dotenv=False).model_copy(update={"tavily_api_key": "tvly-test-0123456789abcdef"})
    out = TavilyClient(s, transport=httpx.MockTransport(handler), sleep=lambda _: None).ground("CVE-2021-44228", "t")
    assert [o["url"] for o in out] == [adv]
    assert "github.com" in seen[0][1]["include_domains"] and all("/" not in d for d in seen[0][1]["include_domains"])
    assert seen[1][1]["urls"] == [adv]  # the repo was never fetched or billed
