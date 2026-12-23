"""Read-only Toloka Platform client: run status and expert verdicts.

Paths and response shapes follow the official SDK (@toloka-platform/sdk, checked 23 Dec 2026):
  GET /api/v2-beta/pipelines/{pipelineId}/runs  -> {runs: [{id, datasetId, createdAt}]}
  GET /api/v2-beta/runs/{runId}/overview        -> {status, items: {total, done}, cost: {spent}}
  GET /api/v2-beta/datasets/{datasetId}/fields  -> {fields: [{id, name}]}
  GET /api/v2-beta/datasets/{datasetId}/rows    -> {rows: [{itemId, cells: {key: {preview, truncated}}}]}

The run overview is marked experimental by Toloka and may change.

STATUS: tested with mocked HTTP only. Check it live with `python scripts/smoke_toloka.py`.

This client only sends GET requests: it cannot start a run, upload data or spend money.
Returned text is written by third parties. It is shown to the analyst and never changes a verifier
verdict, the issue draft or any model prompt.
"""
from __future__ import annotations

import json
import re

import httpx

from app.config import Settings

BASE = "https://platform.toloka.ai/api/v2-beta"
SHOWN_FIELDS = ("item_id", "content", "verdict", "explanation")
_ID = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


class TolokaError(Exception):
    pass


def _cell(value: str) -> str:
    try:  # string cells may arrive JSON-encoded
        decoded = json.loads(value)
    except ValueError:
        return value
    return decoded if isinstance(decoded, str) else value


class TolokaClient:
    def __init__(self, settings: Settings, timeout: float = 20.0, transport: httpx.BaseTransport | None = None):
        if not (settings.toloka_api_key and settings.toloka_pipeline_id):
            raise TolokaError("TOLOKA_API_KEY and TOLOKA_PIPELINE_ID must be set")
        if not _ID.match(settings.toloka_pipeline_id):
            raise TolokaError("TOLOKA_PIPELINE_ID has unexpected characters")
        self.pipeline_id = settings.toloka_pipeline_id
        self._http = httpx.Client(base_url=BASE, timeout=timeout, transport=transport,
                                  headers={"Authorization": f"ApiKey {settings.toloka_api_key}",
                                           "Toloka-Experimental": "true"})  # the run overview needs the opt-in

    def _get(self, path: str, **params) -> dict:
        try:
            r = self._http.get(path, params=params or None)
        except httpx.HTTPError as exc:
            raise TolokaError(f"Toloka unreachable: {type(exc).__name__}") from exc
        if r.status_code != 200:
            raise TolokaError(f"Toloka returned HTTP {r.status_code} for {path.rsplit('/', 1)[-1]}")
        try:
            return r.json()
        except ValueError as exc:
            raise TolokaError("Toloka returned a non-JSON response") from exc

    def latest_review(self) -> dict:
        runs = self._get(f"/pipelines/{self.pipeline_id}/runs").get("runs") or []
        if not runs:
            return {"status": "no runs yet", "done": 0, "total": 0, "spent_usd": "0", "rows": []}
        run = max(runs, key=lambda r: r.get("createdAt", ""))
        run_id, dataset_id = str(run.get("id", "")), str(run.get("datasetId", ""))
        if not (_ID.match(run_id) and _ID.match(dataset_id)):
            raise TolokaError("Toloka returned an unexpected run id")
        overview = self._get(f"/runs/{run_id}/overview")
        names = {f.get("id"): f.get("name") for f in self._get(f"/datasets/{dataset_id}/fields").get("fields") or []}
        rows = []
        for row in self._get(f"/datasets/{dataset_id}/rows", limit=50).get("rows") or []:
            cells = {names.get(k, k): v for k, v in (row.get("cells") or {}).items()}
            out = {n: "" for n in SHOWN_FIELDS}
            for n in SHOWN_FIELDS:
                if n in cells:
                    out[n] = _cell(str(cells[n].get("preview", ""))) + (" ..." if cells[n].get("truncated") else "")
            rows.append(out)
        items = overview.get("items") or {}
        return {"status": str(overview.get("status", "unknown")), "done": items.get("done", 0),
                "total": items.get("total", 0), "spent_usd": str((overview.get("cost") or {}).get("spent", "0")),
                "rows": rows}
