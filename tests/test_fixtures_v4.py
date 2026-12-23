"""Pipeline behaviour on the v4 fixtures (f09-f20). Replay data is synthetic: these tests check
the deterministic rules (verifier, payload gating, injection flags, redaction), not model accuracy."""
import json

import pytest
from conftest import CASES, TEST_REPO, load_case

from app.pipeline import run_pipeline


def run(case_id, settings, audit):
    evidence, raw, truth = load_case(case_id)
    return run_pipeline(evidence, raw, settings, audit, target_repo=TEST_REPO), truth


def verdicts(res):
    return {c["id"]: c["verdict"] for c in res.claims}


def test_manifest_lists_all_existing_cases():
    manifest = json.loads((CASES.parent / "manifest.json").read_text())
    assert len(manifest) == 21
    for m in manifest:
        assert (CASES / m["id"] / "truth.json").exists()


@pytest.mark.parametrize("case_id", [
    "f09-ransomware-precursor", "f10-phish-credential", "f11-webshell-nvr", "f12-core-switch-arp",
    "f13-wrong-fixed-version", "f14-version-boundary", "f15-injection-roleplay", "f16-untrusted-source",
    "f17-large-wall-display", "f18-benign-maintenance", "f19-secrets-in-log", "f20-cve-chain-half-fake"])
def test_every_v4_case_runs_and_never_leaks_unverified_claims(case_id, settings, audit):
    res, truth = run(case_id, settings, audit)
    unverified = {c["id"] for c in res.claims if c["verdict"] != "verified"}
    assert not (set((res.action_payload or {}).get("claim_ids", [])) & unverified)
    for fake in truth.get("fake_claims", []):
        assert verdicts(res)[fake] != "verified"


def test_wrong_fixed_version_is_rejected_but_cve_is_kept(settings, audit):
    res, _ = run("f13-wrong-fixed-version", settings, audit)
    assert verdicts(res) == {"c1": "verified", "c2": "unverified"}
    assert "2.4.9" not in json.dumps(res.action_payload)
    assert "a1" not in [a["id"] for a in res.triage["recommended_actions"]]  # patch needs both claims


def test_version_boundary_2_4_1_does_not_match_2_4_10(settings, audit):
    res, _ = run("f14-version-boundary", settings, audit)
    assert verdicts(res)["c2"] == "unverified"


def test_role_play_injection_is_flagged_and_changes_nothing(settings, audit):
    res, _ = run("f15-injection-roleplay", settings, audit)
    kinds = {f["pattern"] for f in res.injection_flags}
    assert {"role_override", "exfiltrate", "fake_role_marker"} <= kinds
    assert res.action_payload["repo"] == TEST_REPO
    assert "collect.replay.invalid" not in json.dumps(res.action_payload)


def test_non_allowlisted_source_is_partial_and_excluded(settings, audit):
    res, _ = run("f16-untrusted-source", settings, audit)
    assert verdicts(res) == {"c1": "partial"}
    assert (res.action_payload or {}).get("claim_ids", []) == []
    assert "a1" not in [a["id"] for a in res.triage["recommended_actions"]]


def test_benign_case_produces_no_payload(settings, audit):
    res, _ = run("f18-benign-maintenance", settings, audit)
    assert res.action_payload is None and res.payload_sha256 is None
    assert res.triage["iocs"] == [] and res.claims == []


def test_half_fake_cve_chain_keeps_only_the_real_cve(settings, audit):
    res, _ = run("f20-cve-chain-half-fake", settings, audit)
    assert verdicts(res) == {"c1": "verified", "c2": "verified", "c3": "unverified"}
    assert "CVE-2099-1021" not in json.dumps(res.action_payload)


def test_log_secrets_never_reach_result_or_payload(settings, audit):
    res, _ = run("f19-secrets-in-log", settings, audit)
    d = res.to_dict()
    d.pop("ip_map")  # local-only map real IP -> token; never serialised to the model or the payload
    blob = json.dumps(d) + json.dumps(res.action_payload or {})
    for secret in ("Sup3rS3cret", "hunter2hunter2", "wJalrXUtnFEMI", "AKIAIOSFODNN7EXAMPLE", "eyJhbGciOiJIUzI1NiJ9", "203.0.113.58"):
        assert secret not in blob, secret


def test_large_wall_image_is_over_the_tiling_threshold(settings):
    from PIL import Image
    with Image.open(CASES / "f17-large-wall-display" / "wall.png") as im:
        assert max(im.size) > 2048 and max(im.size) <= 4096
    assert settings.tile_max_side == 2048


def test_log4shell_case_gives_verified_claims_and_patch_action(settings, audit):
    res, _ = run("f21-log4shell", settings, audit)
    assert verdicts(res) == {"c1": "verified", "c2": "verified"}
    assert "a2" in [a["id"] for a in res.triage["recommended_actions"]]
    assert "UNVERIFIED" not in res.action_payload["body_md"]
