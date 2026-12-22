"""scripts/smoke_nebius.py with the network mocked: nothing here calls Token Factory."""
import base64
import importlib.util
import json

import httpx
import pytest
from conftest import ROOT

from app.ingest import redactor

spec = importlib.util.spec_from_file_location("smoke_nebius", ROOT / "scripts" / "smoke_nebius.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)

KEY = "nb-test-SECRET-key"


def _live(settings):
    return settings.model_copy(update={
        "replay_mode": False, "nebius_api_key": KEY,
        "nebius_base_url": "https://example.invalid/v1/", "nebius_model": "test/model",
    })


@pytest.fixture()
def fake_ocr(monkeypatch):
    # OCR itself is tested elsewhere; this keeps these tests runnable without tesseract.
    monkeypatch.setattr(smoke, "redact_image", lambda data, mode: (data, "ok", {}))


def _reply(status, body):
    def post(url, json, headers, timeout):
        post.calls.append((url, json))
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))
    post.calls = []
    return post


def _answer():
    triage = {"schema_version": "1", "incident_id": "x", "source_modalities": ["screenshot", "log"],
              "iocs": [{"type": "port", "value": "4444", "evidence_ref": "log:line[1]", "confidence": 0.9}]}
    return {"id": "req-1", "model": "test/model", "usage": {"total_tokens": 5},
            "choices": [{"message": {"content": json.dumps(triage)}}]}


def test_valid_answer(settings, monkeypatch, capsys, fake_ocr):
    post = _reply(200, _answer())
    monkeypatch.setattr(httpx, "post", post)
    assert smoke.run(_live(settings)) == 0
    out = capsys.readouterr().out
    assert "schema: valid" in out and "IOCs: 1" in out and KEY not in out
    assert (settings.data_dir / "smoke_nebius_f01.json").exists()
    url, body = post.calls[0]
    assert url == "https://example.invalid/v1/chat/completions"
    image = body["messages"][1]["content"][1]["image_url"]["url"]
    assert base64.b64decode(image.split(",", 1)[1]).startswith(b"\x89PNG")


def test_http_error_reports_status_only(settings, monkeypatch, capsys, fake_ocr):
    monkeypatch.setattr(httpx, "post", _reply(401, {"error": "body-text-must-not-appear"}))
    monkeypatch.setattr("app.clients.nebius.time.sleep", lambda s: None)
    assert smoke.run(_live(settings)) == 1
    out = capsys.readouterr().out
    assert "401" in out and "body-text" not in out and KEY not in out


def test_nothing_sent_without_ocr(settings, monkeypatch, capsys):
    monkeypatch.setattr(redactor, "ocr_available", lambda: False)
    post = _reply(200, _answer())
    monkeypatch.setattr(httpx, "post", post)
    assert smoke.run(_live(settings)) == 1
    assert post.calls == [] and "Nothing was sent" in capsys.readouterr().out


def test_schema_mismatch_is_explained_and_saved(settings, monkeypatch, capsys, fake_ocr):
    reply = _answer()
    reply["choices"][0] = {"finish_reason": "stop", "message": {"content": '{"summary": "value-not-printed"}'}}
    post = _reply(200, reply)
    monkeypatch.setattr(httpx, "post", post)
    assert smoke.run(_live(settings)) == 1
    out = capsys.readouterr().out
    assert "summary: Extra inputs are not permitted" in out and "value-not-printed" not in out and KEY not in out
    assert "value-not-printed" in (settings.data_dir / "smoke_nebius_f01_raw.txt").read_text()
    system = post.calls[0][1]["messages"][0]["content"]
    assert "JSON Schema:" in system and '"investigate"' in system


def test_corner_boxes_from_the_model_become_width_and_height(settings, monkeypatch):
    reply = _answer()
    triage = json.loads(reply["choices"][0]["message"]["content"])
    triage["visual_findings"] = [{"description": "panel", "bbox": [0.67, 0.18, 0.96, 0.36], "confidence": 0.9}]
    reply["choices"][0]["message"]["content"] = json.dumps(triage)
    monkeypatch.setattr(httpx, "post", _reply(200, reply))
    data, _ = smoke.NebiusClient(_live(settings)).triage(["x"], None)
    assert data["visual_findings"][0]["bbox"] == [0.67, 0.18, 0.29, 0.18]
