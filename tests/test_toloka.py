import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.clients.toloka import TolokaClient, TolokaError
from app.main import create_app


def _settings(settings):
    return settings.model_copy(update={"toloka_api_key": "SECRETKEY", "toloka_pipeline_id": "pl.test-1"})


def _transport(seen, status=200):
    def handler(req):
        seen.append(req)
        p = req.url.path
        if p.endswith("/runs"):
            body = {"runs": [{"id": "r.old", "datasetId": "d.old", "createdAt": "2026-01-01"},
                             {"id": "r.new", "datasetId": "d.new", "createdAt": "2026-12-23"}]}
        elif p.endswith("/overview"):
            body = {"status": "running", "items": {"total": 2, "done": 1}, "cost": {"spent": "1.07"}}
        elif p.endswith("/fields"):
            body = {"fields": [{"id": "f1", "name": "verdict"}]}
        else:
            body = {"rows": [{"itemId": "i1", "cells": {"f1": {"preview": '"incorrect"', "truncated": False},
                                                        "content": {"preview": "claim", "truncated": True}}}]}
        return httpx.Response(status, json=body)
    return httpx.MockTransport(handler)


def test_reads_latest_run_with_get_only(settings):
    seen = []
    out = TolokaClient(_settings(settings), transport=_transport(seen)).latest_review()
    assert out["status"] == "running" and out["done"] == 1 and out["spent_usd"] == "1.07"
    assert out["rows"][0]["verdict"] == "incorrect" and out["rows"][0]["content"] == "claim ..."
    assert {r.method for r in seen} == {"GET"}
    assert all(r.headers["Toloka-Experimental"] == "true" for r in seen)
    assert any("d.new" in r.url.path for r in seen) and not any("r.old" in r.url.path for r in seen)


def test_errors_and_settings_never_show_the_key(settings):
    s = _settings(settings)
    assert "SECRETKEY" not in repr(s)
    with pytest.raises(TolokaError) as exc:
        TolokaClient(s, transport=_transport([], status=401)).latest_review()
    assert "401" in str(exc.value) and "SECRETKEY" not in str(exc.value)


def test_endpoints_without_toloka_and_claim_export(settings):
    c = TestClient(create_app(settings))
    assert c.get("/api/v1/expert-review").json() == {"configured": False}
    d = c.post("/api/v1/incidents", data={"fixture": "f04-fake-cve"}).json()
    r = c.get(f"/api/v1/incidents/{d['incident_id']}/expert-claims.jsonl")
    assert r.status_code == 200
    rows = [json.loads(line) for line in r.text.splitlines()]
    assert rows and all(set(x) == {"item_id", "content", "context"} for x in rows)
    assert len(rows) == sum(cl["verdict"] != "verified" for cl in d["claims"])
