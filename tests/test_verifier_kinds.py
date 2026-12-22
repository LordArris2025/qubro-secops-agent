from app.core.verifier import verify_claim
from app.schemas import Claim

DOMAINS = ["nvd.nist.gov"]


def _src(text):
    return [{"url": "https://nvd.nist.gov/vuln/detail/x", "text": text}]


def test_cve_claim_with_a_version_needle_is_never_verified():
    claim = Claim(id="c1", text="Firmware 2.4.0 is affected", kind="cve", needle="2.4.0")
    assert verify_claim(claim, _src("release 2.4.0"), DOMAINS).verdict == "unverified"


def test_fixed_version_needs_the_named_cve_in_the_same_source():
    claim = Claim(id="c2", text="CVE-2099-1001 is fixed in 2.4.1", kind="fixed_version", needle="2.4.1")
    assert verify_claim(claim, _src("CVE-2099-7777 fixed in 2.4.1"), DOMAINS).verdict == "unverified"
    assert verify_claim(claim, _src("CVE-2099-1001 fixed in 2.4.1"), DOMAINS).verdict == "verified"
