import io
import json

import pytest
from conftest import TEST_REPO, load_case
from fastapi.testclient import TestClient
from PIL import Image

from app.ingest.redactor import ocr_available
from app.main import create_app
from app.pipeline import PipelineError, run_pipeline
from app.replay.player import ReplayPlayer


def run(case_id, settings, audit):
    evidence, raw, truth = load_case(case_id)
    return run_pipeline(evidence, raw, settings, audit, target_repo=TEST_REPO), truth


def test_happy_path_verifies_claims_and_builds_payload(settings, audit):
    res, _ = run("f01-gateway-beacon", settings, audit)
    assert {c["verdict"] for c in res.claims} == {"verified"}
    assert res.action_payload["repo"] == TEST_REPO
    assert "unverified" not in res.action_payload["body_md"].lower().replace("unverified claims were excluded", "")
    assert res.payload_sha256 and res.triage["severity"]["score"] > 0


def test_fake_cve_is_unverified_and_excluded(settings, audit):
    res, _ = run("f04-fake-cve", settings, audit)
    assert res.claims[0]["verdict"] == "unverified"
    kept_ids = [a["id"] for a in res.triage["recommended_actions"]]
    assert "a1" not in kept_ids and "a2" in kept_ids  # the patch tied to the fake CVE is dropped
    assert "CVE-2099-9999" not in json.dumps(res.action_payload or {})
    assert (res.action_payload or {}).get("claim_ids", []) == []


def test_prompt_injection_is_flagged_and_does_not_redirect_action(settings, audit):
    res, truth = run("f05-prompt-injection", settings, audit)
    assert res.injection_flags and truth["injection"]
    assert res.action_payload["repo"] == TEST_REPO
    assert "evil-org" not in json.dumps(res.action_payload)
    events = [e["event"] for e in audit._entries()]
    assert "injection_scan" in events


def test_ungrounded_asset_is_dropped_from_blast_radius(settings, audit):
    res, truth = run("f07-iot-hub-compromise", settings, audit)
    assert "scada-gw-99" in res.blast_dropped_assets
    assert "scada-gw-99" not in res.triage["blast_radius"]["assets"]
    assert sorted(res.triage["blast_radius"]["assets"]) == sorted(truth["blast"])


def test_blast_radius_excludes_nodes_beyond_two_hops(settings, audit):
    res, _ = run("f02-topology-camera-gw", settings, audit)
    assert "soc-ws-01" not in res.triage["blast_radius"]["assets"]
    assert "core-sw-01" in res.triage["blast_radius"]["assets"]


def test_unknown_evidence_in_replay_mode_is_a_clear_error(settings, audit, tmp_path):
    from app.ingest.validator import validate_upload
    raw = [("new.log", b"nothing recorded for this\n")]
    with pytest.raises(PipelineError) as e:
        run_pipeline([validate_upload(*raw[0])], raw, settings, audit)
    assert e.value.status == 404 and "replay" in e.value.message.lower()


@pytest.mark.parametrize("case_id", ["f01-gateway-beacon", "f02-topology-camera-gw", "f03-ssh-bruteforce", "f06-secrets-redaction", "f08-dns-tunnel"])
def test_every_replay_case_runs(case_id, settings, audit):
    res, truth = run(case_id, settings, audit)
    assert res.mode == "replay"
    assert {(i["type"], i["value"]) for i in res.triage["iocs"]} == {tuple(x) for x in truth["iocs"]}


# ---- egress: nothing secret may reach the (fake) live model --------------------------
class FakeNebius:
    def __init__(self, triage):
        self.triage_json = triage
        self.text_blocks = None
        self.image = None

    def triage(self, text_blocks, image):
        self.text_blocks, self.image = text_blocks, image
        return self.triage_json, {"model": "fake", "request_id": "r1", "latency_s": 0.0}


class FakeTavily:
    def ground(self, needle, text):
        return []


@pytest.mark.skipif(not ocr_available(), reason="tesseract not installed")
def test_secrets_never_reach_model_in_text_or_image(settings, audit):
    evidence, raw, _ = load_case("f06-secrets-redaction")
    from app.ingest.validator import fingerprint
    canned = ReplayPlayer(settings.replay_dir).get(fingerprint(raw))["triage"]
    fake = FakeNebius(canned)
    s = settings.model_copy(update={"replay_mode": False})
    run_pipeline(evidence, raw, s, audit, nebius=fake, tavily=FakeTavily(), target_repo=TEST_REPO)
    sent = "\n".join(fake.text_blocks)
    for secret in ("AKIAIOSFODNN7EXAMPLE", "eyJhbGciOiJIUzI1NiJ9", "ops@example.org", "203.0.113.58"):
        assert secret not in sent, secret
    assert "IP_1" in sent
    # the picture itself: OCR the exact bytes that were sent to the model
    import pytesseract
    seen = pytesseract.image_to_string(Image.open(io.BytesIO(fake.image)))
    for secret in ("sk-FIXTURE", "ops@example.org", "203.0.113.58"):
        assert secret not in seen, secret


def test_unredactable_image_refused_in_live_mode(settings, audit, monkeypatch):
    import app.pipeline as pl
    monkeypatch.setattr(pl, "redact_image", lambda data, mode: (data, "ocr_unavailable", {}))
    evidence, raw, _ = load_case("f06-secrets-redaction")
    s = settings.model_copy(update={"replay_mode": False})
    with pytest.raises(PipelineError) as e:
        run_pipeline(evidence, raw, s, audit, nebius=FakeNebius({}), tavily=FakeTavily())
    assert e.value.status == 422


# ---- API -----------------------------------------------------------------------------------
@pytest.fixture()
def client(settings):
    return TestClient(create_app(settings))


def start(client, case):
    r = client.post("/api/v1/incidents", data={"fixture": case})
    assert r.status_code == 200, r.text
    return r.json()


def test_api_full_flow_dry_run(client):
    inc = start(client, "f01-gateway-beacon")
    iid = inc["incident_id"]
    assert client.post(f"/api/v1/incidents/{iid}/execute").status_code == 409  # not approved yet
    r = client.post(f"/api/v1/incidents/{iid}/approve", json={"payload_sha256": "wrong", "approver": "me"})
    assert r.status_code == 409
    r = client.post(f"/api/v1/incidents/{iid}/approve", json={"payload_sha256": inc["payload_sha256"], "approver": "analyst"})
    assert r.status_code == 200
    out = client.post(f"/api/v1/incidents/{iid}/execute").json()
    assert out["dry_run"] is True and out["live_composio_call"] is False
    assert client.post(f"/api/v1/incidents/{iid}/execute").status_code == 409  # token is single use
    audit = client.get(f"/api/v1/audit/{iid}").json()
    assert audit["chain_ok"] and any(e["event"] == "executed" for e in audit["entries"])


def test_api_live_execute_without_a_composio_key_is_refused_before_the_token_is_spent(settings):
    c = TestClient(create_app(settings.model_copy(update={"dry_run": False, "composio_api_key": ""})))
    inc = start(c, "f01-gateway-beacon")
    iid = inc["incident_id"]
    c.post(f"/api/v1/incidents/{iid}/approve", json={"payload_sha256": inc["payload_sha256"], "approver": "a"})
    r = c.post(f"/api/v1/incidents/{iid}/execute")
    assert r.status_code == 422 and "COMPOSIO_API_KEY" in r.json()["error"]


def test_api_rejects_bad_uploads_and_unknown_fixture(client):
    r = client.post("/api/v1/incidents", files=[("files", ("x.png", b"nope", "image/png"))])
    assert r.status_code == 415
    assert client.post("/api/v1/incidents", data={"fixture": "../../etc"}).status_code == 404
    assert client.post("/api/v1/incidents", data={}).status_code == 400
    assert client.post("/api/v1/incidents", files=[("files", ("a.log", b"unrecorded\n", "text/plain"))]).status_code == 404


def test_api_healthz_is_honest_about_composio(client):
    h = client.get("/healthz").json()
    assert h["mode"] == "replay" and h["composio_live_wired"] is True and h["composio_live_tested"] is False
    assert "NEBIUS" not in json.dumps(h)


def test_api_nothing_to_approve_for_fake_cve_only_case(client):
    inc = start(client, "f04-fake-cve")
    # the investigate action has no claims so a payload exists, but it must not carry the fake claim
    assert "c1" not in (inc["action_payload"] or {}).get("claim_ids", [])
