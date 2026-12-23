"""Eight-stage pipeline: ingest, redact, vision+IOC, overlay/graph, ground, verify+draft.
Approval and execution are handled by the API layer (stages 6 and 7)."""
from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from app.config import Settings
from app.core import graph as graphmod
from app.core import overlay as overlaymod
from app.core import tiling
from app.core.approval import payload_sha256
from app.core.audit import AuditLog
from app.core.locate import locate_values
from app.core.scoring import score_severity
from app.core.verifier import verify_claims
from app.ingest import injection
from app.ingest.redactor import redact_image, redact_text
from app.ingest.validator import Evidence, fingerprint
from app.replay.player import ReplayMiss, ReplayPlayer
from app.schemas import TriageResult

Emit = Callable[[str, dict], None]
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class PipelineError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class IncidentResult:
    incident_id: str
    mode: str
    fingerprint: str
    evidence_files: list[dict]
    redaction: dict
    injection_flags: list[dict]
    model_meta: dict
    triage: dict
    overlay_boxes: list[dict]
    overlay_dropped: list[dict]
    blast_dropped_assets: list[str]
    claims: list[dict]
    sources: dict[str, list[str]]
    action_payload: dict | None
    payload_sha256: str | None
    ip_map: dict[str, str] = field(default_factory=dict)  # local only: real IP -> token
    warnings: list[str] = field(default_factory=list)
    ioc_locations: list[list[list[float]]] = field(default_factory=list)  # per IOC, found by local OCR
    image_png: bytes | None = None  # redacted image shown in the UI, never serialised

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d.pop("image_png", None)
        return d


def _lookalike_cves(text: str) -> set[str]:
    return {m.upper() for m in CVE_RE.findall(text)}


def run_pipeline(
    evidence: list[Evidence],
    raw_files: list[tuple[str, bytes]],
    settings: Settings,
    audit: AuditLog,
    emit: Emit | None = None,
    nebius=None,
    tavily=None,
    player: ReplayPlayer | None = None,
    target_repo: str | None = None,
) -> IncidentResult:
    emit = emit or (lambda stage, data: None)
    incident_id = "inc_" + uuid.uuid4().hex[:10]
    fp = fingerprint(raw_files)
    warnings: list[str] = []

    def log(event: str, data: dict) -> None:
        audit.append(event, {"incident_id": incident_id, **data})

    # 1. INGEST ---------------------------------------------------------------
    files_meta = [{"name": e.name, "kind": e.kind, "sha256": e.original_sha256} for e in evidence]
    log("ingested", {"fingerprint": fp, "files": files_meta})
    emit("ingest", {"files": len(evidence)})

    # 2. REDACT ---------------------------------------------------------------
    ip_map: dict[str, str] = {}
    text_blocks: list[str] = []
    redaction = {"text": {}, "image": {}, "ocr": "n/a"}
    flags: list[dict] = []
    image_bytes: bytes | None = None
    for e in evidence:
        if e.kind == "text":
            raw_text = e.data.decode("utf-8")
            for f in injection.scan(raw_text):
                flags.append({**f, "file": e.name})
            res = redact_text(raw_text, settings.redact_ips, ip_map)
            text_blocks.append(f"[{e.name}]\n{res.text}")
            for k, v in res.counts.items():
                redaction["text"][k] = redaction["text"].get(k, 0) + v
        elif image_bytes is None:  # first image only in v1
            red, status, counts = redact_image(e.data, settings.redact_ips)
            redaction["ocr"] = status
            redaction["image"] = counts
            if status == "ocr_unavailable" and not settings.replay_mode and not settings.allow_unredacted_images:
                raise PipelineError(422, "OCR is unavailable so the image cannot be redacted; install tesseract or set ALLOW_UNREDACTED_IMAGES=true")
            if status == "ocr_unavailable":
                warnings.append("OCR unavailable: image was not redacted (allowed only in replay mode or by explicit override)")
            image_bytes = red
    log("redacted", {"counts": redaction, "injection_flags": len(flags)})
    log("injection_scan", {"flags": flags})
    emit("redact", {"counts": redaction, "injection_flags": len(flags)})

    # 3. VISION + IOC ---------------------------------------------------------
    if settings.replay_mode:
        mode = "replay"
        try:
            player = player or ReplayPlayer(settings.replay_dir)
            raw_triage, model_meta = player.triage(fp)
        except ReplayMiss as exc:
            raise PipelineError(404, str(exc)) from exc
        model_meta = {**model_meta, "mode": "replay"}
    else:
        mode = "live"
        if nebius is None:
            raise PipelineError(503, "live mode requires a Nebius client")
        if image_bytes:
            raw_triage, model_meta = tiling.triage_with_tiling(
                nebius, text_blocks, image_bytes, max_side=settings.tile_max_side, tile_size=settings.tile_size,
                overlap=settings.tile_overlap, max_tiles=settings.tile_max)
            if model_meta.get("tiled"):
                warnings.append(f"large image: analysed as overview + {model_meta['tiles']} tiles")
        else:
            raw_triage, model_meta = nebius.triage(text_blocks, image_bytes)
        model_meta = {**model_meta, "mode": "live"}
    triage = TriageResult.model_validate(raw_triage)
    triage = triage.model_copy(update={"incident_id": incident_id})
    log("model_result", {"model_meta": {k: v for k, v in model_meta.items() if k != "usage"}, "iocs": len(triage.iocs)})
    emit("vision", {"iocs": len(triage.iocs), "model": model_meta.get("model", "")})

    # 3b. OVERLAY + GRAPH -----------------------------------------------------
    boxes, dropped_boxes = overlaymod.validate_boxes(triage.visual_findings)
    g = graphmod.build_graph(triage.topology)
    computed = graphmod.blast_radius(g, triage.topology.compromised, settings.blast_hops)
    # The blast radius is computed here; the model's asset list is only checked for invented names.
    _, dropped_assets = graphmod.ground_assets(triage.blast_radius.assets, g)
    kept_assets = computed
    triage = triage.model_copy(update={
        "blast_radius": triage.blast_radius.model_copy(update={
            "assets": kept_assets,
            "edges": [(a, b) for a, b in g.edges if a in kept_assets and b in kept_assets],
        })
    })
    log("overlay_graph", {"boxes_valid": len(boxes), "boxes_dropped": len(dropped_boxes), "assets": len(kept_assets), "assets_dropped": dropped_assets})
    emit("overlay", {"boxes": len(boxes), "blast_assets": len(kept_assets)})

    # 4. GROUND (Tavily) ------------------------------------------------------
    sources_by_claim: dict[str, list[dict]] = {}
    for claim in triage.claims:
        if mode == "replay":
            sources_by_claim[claim.id] = player.ground(fp, claim.id)
        else:
            try:
                sources_by_claim[claim.id] = tavily.ground(claim.needle, claim.text) if tavily else []
            except Exception as exc:  # grounding failure leaves the claim UNVERIFIED
                warnings.append(f"grounding failed for {claim.id}: {type(exc).__name__}")
                sources_by_claim[claim.id] = []
    emit("ground", {"claims": len(triage.claims)})

    # 5. VERIFY + DRAFT -------------------------------------------------------
    verified = verify_claims(triage.claims, sources_by_claim, settings.effective_citation_domains())
    verdicts = {c.id: c.verdict for c in verified}
    actions = [
        a for a in triage.recommended_actions
        if not a.claim_ids or all(verdicts.get(cid) == "verified" for cid in a.claim_ids)
    ]
    excluded = [a.id for a in triage.recommended_actions if a not in actions]
    verified_cves = sum(1 for c in verified if c.kind == "cve" and c.verdict == "verified")
    severity = score_severity(triage.iocs, verified_cves, len(kept_assets), settings.asset_criticality)
    triage = triage.model_copy(update={"claims": verified, "recommended_actions": actions, "severity": severity})
    log("verified", {"verdicts": verdicts, "actions_excluded": excluded})
    emit("verify", {"verdicts": verdicts})

    payload = None
    sha = None
    verified_claims = [c for c in verified if c.verdict == "verified"]
    if verified_claims or actions:
        payload = {
            "toolkit": "github",
            "action": "create_issue",
            "repo": target_repo or (settings.allowed_repos[0] if settings.allowed_repos else ""),
            "title": f"[Qubro draft] {severity.label.upper()} incident {incident_id}",
            "body_md": _issue_body(incident_id, triage, verified_claims),
            "labels": ["security", "qubro-draft"],
            "claim_ids": [c.id for c in verified_claims],
        }
        sha = payload_sha256(payload)
        log("payload_drafted", {"payload_sha256": sha, "repo": payload["repo"], "claim_ids": payload["claim_ids"]})
    emit("draft", {"payload_sha256": sha})

    return IncidentResult(
        incident_id=incident_id, mode=mode, fingerprint=fp, evidence_files=files_meta,
        redaction=redaction, injection_flags=flags, model_meta=model_meta,
        triage=triage.model_dump(mode="json"), overlay_boxes=boxes, overlay_dropped=dropped_boxes,
        blast_dropped_assets=dropped_assets, ip_map=ip_map, image_png=image_bytes,
        claims=[c.model_dump(mode="json") for c in verified],
        sources={cid: [s["url"] for s in srcs] for cid, srcs in sources_by_claim.items()},
        action_payload=payload, payload_sha256=sha, warnings=warnings,
        ioc_locations=locate_values(image_bytes, [i.value for i in triage.iocs]),
    )


def _cve_note(value: str, claims) -> str:
    """Flag a CVE id read from the evidence that no cve claim has verified."""
    ids = _lookalike_cves(value)
    if not ids:
        return ""
    ok = set()
    for c in claims:
        if c.kind == "cve" and c.verdict == "verified":
            ok |= _lookalike_cves(c.needle)
    return "" if ids <= ok else " **UNVERIFIED: seen in evidence, no supporting source**"


def _issue_body(incident_id: str, triage: TriageResult, verified_claims) -> str:
    lines = [f"## Incident {incident_id}", "", f"**Severity:** {triage.severity.label} ({triage.severity.score}/100)" if triage.severity else ""]
    lines += ["", "### Indicators"] + [f"- `{i.type}`: `{i.value}` (confidence {i.confidence:.2f}){_cve_note(i.value, triage.claims)}" for i in triage.iocs]
    if triage.blast_radius.assets:
        lines += ["", "### Blast radius"] + [f"- {a}" for a in triage.blast_radius.assets]
        if triage.blast_radius.isolation_plan:
            lines += ["", f"_Draft isolation plan (not executed):_ {triage.blast_radius.isolation_plan}"]
    if verified_claims:
        lines += ["", "### Verified claims (source cited)"]
        lines += [f"- {c.text} ([source]({c.citation.url}))" for c in verified_claims]
    lines += ["", "_Drafted by Qubro SecOps Agent. Unverified claims were excluded._"]
    return "\n".join(lines)
