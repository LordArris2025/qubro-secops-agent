import pytest

from app.core import graph as graphmod
from app.core.approval import ApprovalError, ApprovalGate, payload_sha256
from app.core.audit import AuditLog
from app.core.overlay import box_problem, iou, validate_boxes
from app.core.verifier import host_allowed, verify_claim
from app.schemas import Claim, Topology, VisualFinding

DOMAINS = ["nvd.nist.gov", "replay.invalid"]


def mk(needle, kind="cve"):
    text = "t" if kind == "cve" else "CVE-2099-1001 is fixed"
    return Claim(id="c1", text=text, kind=kind, needle=needle)


def src(url, text):
    return [{"url": url, "text": text}]


# ---- verifier ----------------------------------------------------------
def test_verified_on_allowlisted_domain():
    c = verify_claim(mk("CVE-2099-1001"), src("https://nvd.nist.gov/x", "Details for cve-2099-1001 here."), DOMAINS)
    assert c.verdict == "verified" and c.citation.url


def test_partial_on_non_allowlisted_domain():
    c = verify_claim(mk("CVE-2099-1001"), src("https://random-blog.example/x", "CVE-2099-1001 explained"), DOMAINS)
    assert c.verdict == "partial"


def test_unverified_when_absent():
    c = verify_claim(mk("CVE-2099-9999"), src("https://nvd.nist.gov/x", "CVE-2099-1004 only"), DOMAINS)
    assert c.verdict == "unverified" and c.citation.url is None


def test_version_must_not_match_longer_version():
    assert verify_claim(mk("2.4.1", "fixed_version"), src("https://nvd.nist.gov/x", "CVE-2099-1001. Fixed in 2.4.10."), DOMAINS).verdict == "unverified"
    assert verify_claim(mk("2.4.1", "fixed_version"), src("https://nvd.nist.gov/x", "CVE-2099-1001. Fixed in 2.4.1.5."), DOMAINS).verdict == "unverified"
    assert verify_claim(mk("2.4.1", "fixed_version"), src("https://nvd.nist.gov/x", "CVE-2099-1001. Upgrade to 2.4.1."), DOMAINS).verdict == "verified"


def test_cve_must_not_match_longer_id():
    assert verify_claim(mk("CVE-2099-100"), src("https://nvd.nist.gov/x", "CVE-2099-1001 only"), DOMAINS).verdict == "unverified"


def test_separator_variation_and_empty_needle():
    assert verify_claim(mk("CVE 2099 1001"), src("https://nvd.nist.gov/x", "see CVE-2099-1001"), DOMAINS).verdict == "verified"
    assert verify_claim(mk(""), src("https://nvd.nist.gov/x", "anything"), DOMAINS).verdict == "unverified"


def test_host_allowlist_matches_subdomains_not_lookalikes():
    assert host_allowed("https://services.nvd.nist.gov/a", DOMAINS)
    assert not host_allowed("https://evilnvd.nist.gov.attacker.example/a", DOMAINS)
    assert not host_allowed("https://notnvd.nist.gov.example/a", DOMAINS)


# ---- approval ------------------------------------------------------------
PAYLOAD = {"toolkit": "github", "action": "create_issue", "repo": "o/r", "title": "t", "body_md": "b", "labels": [], "claim_ids": ["c1"]}


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def test_approval_happy_path_and_single_use():
    g = ApprovalGate("s", 600)
    tok = g.issue(PAYLOAD, "analyst")
    g.verify_and_consume(tok, PAYLOAD, ["o/r"])
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume(tok, PAYLOAD, ["o/r"])
    assert e.value.code == "replayed"


def test_tampered_payload_rejected():
    g = ApprovalGate("s")
    tok = g.issue(PAYLOAD, "a")
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume(tok, {**PAYLOAD, "title": "changed"}, ["o/r"])
    assert e.value.code == "mismatch"


def test_expired_token_rejected():
    clock = Clock()
    g = ApprovalGate("s", 600, clock)
    tok = g.issue(PAYLOAD, "a")
    clock.t += 601
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume(tok, PAYLOAD, ["o/r"])
    assert e.value.code == "expired"


def test_repo_not_in_allowlist_rejected():
    g = ApprovalGate("s")
    tok = g.issue({**PAYLOAD, "repo": "evil/x"}, "a")
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume(tok, {**PAYLOAD, "repo": "evil/x"}, ["o/r"])
    assert e.value.code == "repo_not_allowed"


def test_forged_signature_rejected():
    g = ApprovalGate("s")
    tok = g.issue(PAYLOAD, "a")
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume({**tok, "expires_at": tok["expires_at"] + 9999}, PAYLOAD, ["o/r"])
    assert e.value.code == "bad_token"
    other = ApprovalGate("different-secret")
    with pytest.raises(ApprovalError):
        other.verify_and_consume(tok, PAYLOAD, ["o/r"])


def test_payload_hash_is_key_order_independent():
    assert payload_sha256({"a": 1, "b": 2}) == payload_sha256({"b": 2, "a": 1})


# ---- audit -----------------------------------------------------------------
def test_audit_chain_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(4):
        log.append("evt", {"incident_id": "x", "i": i})
    assert log.verify() == (True, None)
    lines = log.path.read_text().splitlines()
    lines[1] = lines[1].replace('"i": 1', '"i": 99')
    log.path.write_text("\n".join(lines) + "\n")
    ok, bad = log.verify()
    assert not ok and bad == 2


def test_audit_detects_removed_entry(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(3):
        log.append("evt", {"i": i})
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert log.verify()[0] is False


# ---- overlay and graph --------------------------------------------------------
@pytest.mark.parametrize("bbox,expected", [
    ([0.1, 0.1, 0.2, 0.2], None),
    ([0.9, 0.9, 0.3, 0.3], "outside the image"),
    ([0.1, 0.1, -0.2, 0.2], "negative origin or empty size"),
    ([0.1, 0.1, 0.001, 0.001], "implausibly small"),
    ([0.0, 0.0, 1.0, 1.0], "covers almost the whole image"),
    ([float("nan"), 0, 0.1, 0.1], "not four finite numbers"),
])
def test_box_validation(bbox, expected):
    assert box_problem(bbox) == expected


def test_validate_boxes_splits_valid_and_dropped():
    good = VisualFinding(description="g", bbox=[0.1, 0.1, 0.2, 0.2], confidence=0.9)
    bad = VisualFinding(description="b", bbox=[0.9, 0.9, 0.3, 0.3], confidence=0.9)
    valid, dropped = validate_boxes([good, bad])
    assert len(valid) == 1 and dropped[0]["reason"] == "outside the image"


def test_iou():
    assert iou([0, 0, 0.5, 0.5], [0, 0, 0.5, 0.5]) == pytest.approx(1.0)
    assert iou([0, 0, 0.2, 0.2], [0.5, 0.5, 0.2, 0.2]) == 0.0


def test_blast_radius_hops_and_grounding():
    t = Topology(nodes=["a", "b", "c", "d"], edges=[("a", "b"), ("b", "c"), ("c", "d"), ("x", "a")], compromised=["a"])
    g = graphmod.build_graph(t)
    assert graphmod.blast_radius(g, ["a"], hops=2) == ["a", "b", "c"]
    assert "x" not in g  # edge to unknown node ignored
    kept, dropped = graphmod.ground_assets(["a", "ghost"], g)
    assert kept == ["a"] and dropped == ["ghost"]


# ---- approval: persistence, atomic single use, canonical formula (v2) ---------------------
def test_signature_matches_canonical_formula():
    import hashlib
    import hmac
    g = ApprovalGate("topsecret")
    tok = g.issue(PAYLOAD, "a")
    expect = hmac.new(b"topsecret", f"{tok['payload_sha256']}|{tok['nonce']}|{tok['expires_at']}".encode(), hashlib.sha256).hexdigest()
    assert tok["signature"] == expect


def test_single_use_survives_restart(tmp_path):
    db = tmp_path / "approvals.db"
    g1 = ApprovalGate("s", 600, db_path=db)
    tok = g1.issue(PAYLOAD, "a")
    g1.verify_and_consume(tok, PAYLOAD, ["o/r"])
    g2 = ApprovalGate("s", 600, db_path=db)  # simulated process restart
    with pytest.raises(ApprovalError) as e:
        g2.verify_and_consume(tok, PAYLOAD, ["o/r"])
    assert e.value.code == "replayed"


def test_unused_token_still_valid_after_restart(tmp_path):
    db = tmp_path / "approvals.db"
    tok = ApprovalGate("s", 600, db_path=db).issue(PAYLOAD, "a")
    ApprovalGate("s", 600, db_path=db).verify_and_consume(tok, PAYLOAD, ["o/r"])


def test_concurrent_execute_exactly_one_wins(tmp_path):
    import threading
    import time

    def slow_clock():
        # Called between the SELECT and the UPDATE: widens the race window so every thread
        # passes the "unused" check before any of them consumes the token.
        time.sleep(0.05)
        return time.time()

    g = ApprovalGate("s", 600, clock=slow_clock, db_path=tmp_path / "approvals.db")
    tok = g.issue(PAYLOAD, "a")
    barrier = threading.Barrier(8)
    results: list[str] = []

    def worker():
        barrier.wait()
        try:
            g.verify_and_consume(tok, PAYLOAD, ["o/r"])
            results.append("ok")
        except ApprovalError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count("ok") == 1 and results.count("replayed") == 7


def test_token_from_other_secret_or_unknown_nonce_rejected(tmp_path):
    forged = ApprovalGate("s", 600).issue(PAYLOAD, "a")  # valid signature, but nonce never stored in this db
    g = ApprovalGate("s", 600, db_path=tmp_path / "approvals.db")
    with pytest.raises(ApprovalError) as e:
        g.verify_and_consume(forged, PAYLOAD, ["o/r"])
    assert e.value.code == "bad_token"
