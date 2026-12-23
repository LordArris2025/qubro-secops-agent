"""FastAPI service. In-memory incident store (single process, demo scale)."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.clients.composio_gh import ComposioError, ComposioGitHub, ComposioNotWired, ComposioRefused
from app.clients.nebius import NebiusClient, NebiusError
from app.clients.tavily import TavilyClient, TavilyError
from app.clients.toloka import TolokaClient, TolokaError
from app.config import ROOT, Settings, load_settings
from app.core.approval import ApprovalError, ApprovalGate
from app.core.audit import AuditLog
from app.ingest.redactor import redact_text
from app.ingest.validator import UploadRejected, validate_upload
from app.pipeline import IncidentResult, PipelineError, run_pipeline

UI_DIR = ROOT / "app" / "ui"
MAX_FILES = 6


def create_app(settings: Settings | None = None, composio: ComposioGitHub | None = None) -> FastAPI:
    s = settings or load_settings()
    app = FastAPI(title="Qubro SecOps Agent", version=(ROOT / "VERSION").read_text().strip())
    audit = AuditLog(s.data_dir / "audit.jsonl")
    s.data_dir.mkdir(parents=True, exist_ok=True)
    gate = ApprovalGate(s.approval_secret, s.approval_ttl_seconds, db_path=s.data_dir / "approvals.db")
    composio = composio or ComposioGitHub(s)
    incidents: dict[str, dict] = {}
    publish_lock = threading.Lock()

    @app.middleware("http")
    async def revalidate_ui(request, call_next):
        response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # so an updated UI shows without a hard refresh
        return response

    def _clients():
        if s.replay_mode:
            return None, None
        try:
            return NebiusClient(s), TavilyClient(s)
        except Exception as exc:
            raise HTTPException(503, f"live mode not configured: {exc}") from exc

    def _run(raw_files: list[tuple[str, bytes]]) -> dict:
        try:
            evidence = [validate_upload(n, d) for n, d in raw_files]
        except UploadRejected as exc:
            raise HTTPException(exc.status, exc.message) from exc
        events: list[dict] = []
        nebius, tavily = _clients()
        try:
            res: IncidentResult = run_pipeline(
                evidence, raw_files, s, audit,
                emit=lambda stage, data: events.append({"stage": stage, "data": data}),
                nebius=nebius, tavily=tavily,
            )
        except PipelineError as exc:
            raise HTTPException(exc.status, exc.message) from exc
        except (NebiusError, TavilyError) as exc:
            raise HTTPException(502, str(exc)) from exc
        record = {"result": res, "events": events, "token": None, "executed": None}
        incidents[res.incident_id] = record
        return record

    @app.get("/healthz")
    def healthz():
        return {
            "status": "ok", "version": app.version,
            "mode": "replay" if s.replay_mode else "live",
            "dry_run": s.dry_run,
            "nebius_configured": bool(s.nebius_api_key and s.nebius_base_url and s.nebius_model),
            "tavily_configured": bool(s.tavily_api_key),
            "composio_configured": bool(s.composio_api_key),
            "composio_live_wired": True,
            "composio_live_tested": True,  # one real issue created on a test account, 2026-12-21 (see CHANGELOG v7)
        }

    @app.get("/api/v1/fixtures")
    def list_fixtures():
        manifest = s.fixtures_dir / "manifest.json"
        return json.loads(manifest.read_text()) if manifest.exists() else []

    @app.post("/api/v1/incidents")
    async def create_incident(files: list[UploadFile] = File(default=[]), fixture: str = Form(default="")):
        raw: list[tuple[str, bytes]] = []
        if fixture:
            base = (s.fixtures_dir / "cases" / fixture).resolve()
            if not str(base).startswith(str((s.fixtures_dir / "cases").resolve())) or not base.is_dir():
                raise HTTPException(404, "unknown fixture")
            raw = [(p.name, p.read_bytes()) for p in sorted(base.iterdir()) if p.suffix.lower() in {".png", ".log", ".txt", ".json", ".csv", ".jpg"} and p.name != "truth.json"]
        else:
            if not files or len(files) > MAX_FILES:
                raise HTTPException(400, f"upload between 1 and {MAX_FILES} files")
            for f in files:
                raw.append((f.filename or "upload", await f.read()))
        rec = _run(raw)
        return _public(rec)

    def _get(incident_id: str) -> dict:
        rec = incidents.get(incident_id)
        if rec is None:
            raise HTTPException(404, "incident not found")
        return rec

    def _public(rec: dict) -> dict:
        d = rec["result"].to_dict()
        d["has_image"] = rec["result"].image_png is not None
        d["approved"] = rec["token"] is not None
        d["executed"] = rec["executed"]
        return d

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str):
        return _public(_get(incident_id))

    @app.get("/api/v1/incidents/{incident_id}/image")
    def get_image(incident_id: str):
        img = _get(incident_id)["result"].image_png
        if img is None:
            raise HTTPException(404, "no image for this incident")
        return Response(img, media_type="image/png")

    @app.get("/api/v1/incidents/{incident_id}/events")
    def get_events(incident_id: str):
        events = _get(incident_id)["events"]

        def gen():
            for ev in events:
                yield f"event: stage\ndata: {json.dumps(ev)}\n\n"
                time.sleep(0.15)
            yield "event: done\ndata: {}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    def _refuse_if_published(rec: dict) -> None:
        """One incident, at most one real issue: a new approval must not publish it again."""
        if (rec["executed"] or {}).get("live_composio_call"):
            raise HTTPException(409, "already published: this incident has a GitHub issue")

    @app.post("/api/v1/incidents/{incident_id}/approve")
    def approve(incident_id: str, body: dict):
        rec = _get(incident_id)
        res: IncidentResult = rec["result"]
        _refuse_if_published(rec)
        if res.action_payload is None:
            raise HTTPException(409, "nothing to approve: no verified claims or actions")
        if body.get("payload_sha256") != res.payload_sha256:
            raise HTTPException(409, "approval does not match the current payload")
        approver = str(body.get("approver") or "").strip()
        if not approver:
            raise HTTPException(400, "approver is required")
        token = gate.issue(res.action_payload, approver)
        rec["token"] = token
        audit.append("approved", {"incident_id": incident_id, "approver": approver, "payload_sha256": res.payload_sha256})
        return token

    @app.post("/api/v1/incidents/{incident_id}/execute")
    def execute(incident_id: str, body: dict | None = None):
        rec = _get(incident_id)
        with publish_lock:  # single process, demo scale: executions run one at a time
            _refuse_if_published(rec)
            return _execute(incident_id, rec)

    def _execute(incident_id: str, rec: dict) -> dict:
        res: IncidentResult = rec["result"]
        if rec["token"] is None or res.action_payload is None:
            raise HTTPException(409, "not approved")
        payload = res.action_payload
        if not s.dry_run:
            # Local safety rules run BEFORE the one-time token is spent, so a refusal can be fixed and retried.
            try:
                composio.check_payload(payload)
            except ComposioRefused as exc:
                audit.append("execute_refused", {"incident_id": incident_id, "reason": str(exc)})
                raise HTTPException(422, f"refused: {exc}") from exc
        try:
            gate.verify_and_consume(rec["token"], payload, s.allowed_repos)
        except ApprovalError as exc:
            audit.append("execute_rejected", {"incident_id": incident_id, "code": exc.code})
            raise HTTPException(409, f"{exc.code}: {exc.message}") from exc
        try:
            out = composio.create_issue(payload, s.dry_run)
        except ComposioNotWired as exc:
            audit.append("execute_failed", {"incident_id": incident_id, "reason": "composio_sdk_missing"})
            raise HTTPException(501, str(exc)) from exc
        except (ComposioRefused, ComposioError) as exc:
            # The one-time token is already spent: a failed live call must be re-approved, never silently retried.
            audit.append("execute_failed", {"incident_id": incident_id, "reason": str(exc)})
            raise HTTPException(502 if isinstance(exc, ComposioError) else 422, str(exc)) from exc
        rec["executed"] = out
        audit.append("executed", {"incident_id": incident_id, "dry_run": s.dry_run, "live_composio_call": out.get("live_composio_call", False),
                                  "issue_url": out.get("issue_url")})
        return out

    @app.get("/api/v1/expert-review")
    def expert_review():
        if not (s.toloka_api_key and s.toloka_pipeline_id):
            return {"configured": False}
        try:
            return {"configured": True, **TolokaClient(s).latest_review()}
        except TolokaError as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.get("/api/v1/incidents/{incident_id}/expert-claims.jsonl")
    def expert_claims(incident_id: str):
        """Unverified claims as a file the analyst can upload to Toloka by hand. The app sends nothing."""
        claims = [c for c in _get(incident_id)["result"].claims if c["verdict"] != "verified"]
        if not claims:
            raise HTTPException(404, "no unverified claims to review")
        lines = [json.dumps({"item_id": f"{incident_id}-{c['id']}", "content": redact_text(c["text"], "all").text,
                             "context": "Security claim taken from incident evidence; no trusted source was found."})
                 for c in claims]
        return Response("\n".join(lines) + "\n", media_type="application/x-ndjson",
                        headers={"Content-Disposition": f'attachment; filename="expert-claims-{incident_id}.jsonl"'})

    @app.get("/api/v1/audit/{incident_id}")
    def audit_export(incident_id: str):
        ok, bad = audit.verify()
        return {"chain_ok": ok, "first_bad_seq": bad, "entries": audit.for_incident(incident_id)}

    @app.exception_handler(HTTPException)
    async def _http(_, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    @app.get("/")
    def index():
        return FileResponse(UI_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=UI_DIR), name="static")
    return app


app = create_app() if (Path(__file__).parent.parent / "VERSION").exists() else None
