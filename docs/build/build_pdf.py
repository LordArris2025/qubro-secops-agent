#!/usr/bin/env python3
"""Build docs/Qubro_SecOps_Agent_System_Documentation.pdf.

Needs reportlab, Pillow, Graphviz (`dot`) and Mermaid CLI (`mmdc`).  Run: python docs/build/build_pdf.py
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "Qubro_SecOps_Agent_System_Documentation.pdf"
VERSION = (ROOT / "VERSION").read_text().strip()
DATE = "25 December 2026"
INK, GOLD, PALE, LINE = map(colors.HexColor, ("#2B2205", "#8A6A00", "#FFF6CC", "#D9C77A"))
W = A4[0] - 36 * mm

base = ParagraphStyle("b", fontName="Helvetica", fontSize=10, leading=14, textColor=colors.HexColor("#1F1B10"), spaceAfter=6)
H1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=INK, spaceBefore=12, spaceAfter=10)
H2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=12, leading=16, textColor=GOLD, spaceBefore=8, spaceAfter=5)
CELL = ParagraphStyle("c", parent=base, fontSize=8.6, leading=11.4, spaceAfter=0)
HEAD = ParagraphStyle("ch", parent=CELL, fontName="Helvetica-Bold", textColor=INK)
BUL = ParagraphStyle("bu", parent=base, leftIndent=12, bulletIndent=2, spaceAfter=3)
CAP = ParagraphStyle("cap", parent=base, fontSize=8.5, leading=11, textColor=GOLD, alignment=1)
CODE = ParagraphStyle("code", parent=base, fontName="Courier", fontSize=8, leading=10.6, backColor=PALE, borderPadding=6,
                      leftIndent=6, spaceBefore=4, spaceAfter=10)


def esc(t: str) -> str:
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def P(t: str, st=base):
    return Paragraph(esc(t), st)


def bullets(*items):
    return [Paragraph(esc(i), BUL, bulletText="•") for i in items]


def table(rows, widths):
    data = [[P(c, HEAD if i == 0 else CELL) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[W * w for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), PALE), ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    return [t, Spacer(1, 8)]


def picture(path: Path, caption: str, max_h=200 * mm, max_w=W):
    w, h = PILImage.open(path).size
    k = min(max_w / w, max_h / h)
    return [Image(str(path), width=w * k, height=h * k), Spacer(1, 4), P(caption, CAP)]


class Doc(BaseDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Paragraph) and f.style is H1:
            self.notify("TOCEntry", (0, f.getPlainText(), self.page))


def footer(c, doc):
    if doc.page == 1:
        return
    c.setFont("Helvetica", 7.5)
    c.setFillColor(GOLD)
    c.drawString(18 * mm, 10 * mm, f"Qubro SecOps Agent | System documentation | {VERSION}")
    c.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")


def render_diagrams(tmp: Path) -> dict:
    d = ROOT / "docs" / "diagrams"
    out = {}
    for n in ("arch", "flow", "verifier"):
        out[n] = tmp / f"{n}.png"
        subprocess.run(["dot", "-Tpng", "-Gdpi=170", str(d / f"{n}.dot"), "-o", str(out[n])], check=True)
    out["seq"] = tmp / "seq.png"
    subprocess.run(["mmdc", "-i", str(d / "seq.mmd"), "-o", str(out["seq"]), "-s", "3", "-q"], check=True)
    return out


def story(fig: dict) -> list:
    s: list = []
    s += [Spacer(1, 14 * mm)]
    s += picture(ROOT / "docs" / "assets" / "banner.jpg", "", max_h=105 * mm)
    s += [Spacer(1, 6 * mm), Paragraph("Qubro SecOps Agent", ParagraphStyle("t", parent=H1, fontSize=26, leading=30)),
          P("System documentation: architecture, system flow and technical reference", H2)]
    s += table([["Item", "Value"], ["Version", f"{VERSION} (documents the code at this release)"], ["Date", DATE],
                ["Author", "Hasrizal Husin"], ["Repository", "github.com/LordArris2025/qubro-secops-agent"],
                ["Licence", "Apache-2.0"],
                ["Live demo", "qubro-secops-agent.onrender.com (no login; the first load may take about a minute)"],
                ["Video", "youtu.be/OuHsLxv8uZU"],
                ["Stack", "Python 3.11+, FastAPI, Pydantic v2, networkx, Pillow + Tesseract OCR, SQLite; Nebius Token Factory "
                          "(NVIDIA Nemotron 3.5 Super VL), Tavily, Composio Tool Router, Toloka"]], [0.2, 0.8])
    s += [P("Built with Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka. This document "
            "separates what is implemented and tested from what has been run live; section 2 lists the status of every integration.")]
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle("toc", parent=base, fontSize=10.5, leading=17)]
    s += [PageBreak(), Paragraph("Contents", H2), toc, PageBreak()]

    s += [P("1. Overview", H1), P("Security analysts triage incidents from screenshots (SOC dashboards, network diagrams) and "
          "logs. Qubro SecOps Agent turns that mixed evidence into a short, source-cited incident draft and lets a human "
          "approve the single follow-up action, a GitHub issue. One rule shapes it: nothing the model says reaches an action "
          "unless deterministic code has checked it, and nothing is written without a human approval bound to the exact payload.")]
    s += [P("1.1 What it does", H2)] + bullets(
        "Accepts up to 6 files per incident: PNG/JPEG/WebP screenshots and UTF-8 text (.txt .log .json .csv).",
        "Redacts secrets, emails and public IPs locally (text by pattern, images by OCR) before any external call.",
        "Asks a vision-language model on Nebius Token Factory for indicators, boxes, a topology graph and claims, as strict JSON.",
        "Grounds CVE and fixed-version claims with Tavily, then runs a deterministic Citation Verifier.",
        "Shows where indicators sit on the screenshot, computes a blast radius, scores severity and drafts a GitHub issue.",
        "Creates the issue through Composio only after a human approval; dry-run is the default.",
        "Sends claims without a trusted source to human expert review on Toloka and shows the verdicts to the analyst.",
        "Writes every step to a hash-chained audit log.")
    s += [P("1.2 What it deliberately does not do", H2)] + bullets(
        "It does not isolate hosts, change firewall rules or patch anything. The isolation plan is drafted text, never executed.",
        "It does not let the model choose tools, repositories or URLs. Orchestration is code.",
        "It does not send raw evidence outside the machine it runs on.")

    s += [P("2. Status and provenance", H1), P(f"Status at {VERSION}, {DATE}. 'Live' means run against the real service by the "
          "author on his own machine; 'mocked' means covered by tests with fake HTTP or SDK objects.")]
    s += table([["Area", "State", "Evidence"],
        ["Pipeline, verifier, redaction, approval, audit, overlay, graph, UI, API", "Implemented, tested", "205 automated tests; ruff clean"],
        ["Replay mode (no keys)", "Works", "Synthetic placeholder responses, not model output"],
        ["Nebius Token Factory", "Run live", "22-23 Dec 2026: fixtures f01-f05 and f21 in the app. First answers failed the schema; fixed in v13-v14. 25 Dec: f21 on the hosted demo"],
        ["Tavily", "Run live", "21 Dec smoke test; 23 Dec live runs, including cve.org sources for CVE-2021-44228 (f21)"],
        ["Composio / GitHub", "Run live", "21 Dec script write; 23 Dec issues from the app into a test repository. That run created a duplicate, fixed in v23 (fix covered by tests, not re-run live)"],
        ["Approve and execute through the UI", "Run live", "Dry-run on 22 Dec; real write on 23 Dec"],
        ["Toloka expert review", "Run once; reader confirmed live", "23 Dec: 2 test claims, 1 expert, $2.82. 24 Dec: the app read the result"],
        ["Hosted public demo", "Run live", "Render, 25 Dec 2026: live model answer for f21, claim verified from cve.org"],
        ["Tiling for large screenshots", "Unit-tested only", "Fake client; not run against the real model"],
        ["Recorder for live responses", "Written, not wired", "Not reachable from the API yet"],
        ["Benchmark harness", "Works", "Checks the pipeline on replay data"]], [0.33, 0.19, 0.48])

    s += [P("2.1 Evidence", H2)]
    ev = ROOT / "docs" / "evidence"
    s += picture(ev / "live-run-f21.png", "Live run on the hosted demo, f21: Nemotron on Nebius, claim verified from cve.org (25 Dec 2026).", max_h=85 * mm)
    s += [Spacer(1, 8)] + picture(ev / "toloka-panel.png", "Toloka expert verdicts read by the app (trial run of 23 Dec 2026).", max_h=85 * mm)
    s += [PageBreak(), P("3. System architecture", H1)]
    s += picture(fig["arch"], "Figure 1. Components and trust zones. The app only reads from Toloka.", max_h=125 * mm)
    s += [Spacer(1, 8), P("3.1 Components", H2)]
    s += table([["Component", "Module", "Responsibility"],
        ["HTTP API and UI host", "app/main.py", "FastAPI app factory, in-memory incident store, approve/execute, static UI"],
        ["Pipeline", "app/pipeline.py", "Runs stages 1-7, calls clients and verifier, writes audit entries"],
        ["Validator", "app/ingest/validator.py", "Size limits, file signature, dimension cap, EXIF strip, fingerprint"],
        ["Redactor", "app/ingest/redactor.py", "Secret/PII patterns and IP tokens for text; two-pass line OCR and filled boxes for images"],
        ["Injection scanner", "app/ingest/injection.py", "Six English heuristics, for visibility only"],
        ["Nebius client", "app/clients/nebius.py", "Direct HTTPS call, schema in the prompt, one repair prompt, retries"],
        ["Tiling", "app/core/tiling.py", "Overview plus overlapping tiles for large screenshots (live only)"],
        ["Tavily client", "app/clients/tavily.py", "Search and Extract with host and path allowlist"],
        ["Citation Verifier", "app/core/verifier.py", "Allowlist and exact-identifier matching"],
        ["Overlay, locate, graph", "app/core/overlay.py, locate.py, graph.py", "Box sanity rules; find indicator text on the image; topology and blast radius"],
        ["Severity scorer", "app/core/scoring.py", "Explainable 0-100 score"],
        ["Approval Gate", "app/core/approval.py", "HMAC token bound to payload hash, nonce and expiry; single use"],
        ["Composio client", "app/clients/composio_gh.py", "Local safety checks, dry-run, live GITHUB_CREATE_AN_ISSUE"],
        ["Toloka client", "app/clients/toloka.py", "GET-only reader of the latest review run"],
        ["Audit log", "app/core/audit.py", "Append-only, hash-chained JSONL"],
        ["Replay", "app/replay/", "Cached model and Tavily responses by evidence fingerprint"]], [0.22, 0.29, 0.49])

    s += [P("4. Trust zones and data egress", H1), P("Everything raw stays on the machine. External services get only what this table allows.")]
    s += table([["Data item", "Sent to", "Notes"],
        ["Uploaded files (raw)", "nobody", "Validated and hashed"],
        ["Redacted text and image", "Nebius", "Secrets and emails removed or covered, public IPs replaced or covered"],
        ["IP map (real IP to IP_n)", "nobody", "Shown in the local UI only"],
        ["Claim identifiers and claim text", "Tavily", "Derived from redacted evidence"],
        ["Issue title and body", "GitHub via Composio", "Only after approval; re-scanned and refused if anything would still be redacted"],
        ["Unverified claims", "Toloka, by hand", "The app offers a redacted JSONL download; the analyst uploads it. The app sends nothing"],
        ["API keys, approval secret", "only their own service", "From .env (git-ignored); hidden from repr and error messages"],
        ["Audit log, approvals database", "nobody", "Local files under data/"]], [0.3, 0.19, 0.51])
    s += [P("OCR redaction is best effort: a secret that OCR misreads is not covered. In live mode the image is refused (HTTP 422) "
            "if OCR is unavailable, unless ALLOW_UNREDACTED_IMAGES=true is set on purpose.")]

    s += [PageBreak(), P("5. System flow", H1), P("Stages 1-7 run inside the pipeline. Expert review, approval and execution are separate, so humans sit between draft and action. In this version the upload to Toloka is done by hand and approval is not blocked while a review is pending.")]
    s += picture(fig["flow"], "Figure 2. Pipeline stages. Red notes show how each stage rejects, drops or refuses.", max_h=185 * mm)
    s += [P("5.1 Stage notes", H2)] + bullets(
        "Ingest: image 10 MB and 4096 px longest side; text 2 MB; file signature must match the extension. The fingerprint is SHA-256 over the sorted file hashes.",
        "Redaction: [REDACTED:KIND] for private keys, cloud keys, JWTs, bearer and API keys and emails; public IPv4 becomes IP_1, IP_2 and so on. Image patterns run over whole OCR lines in two passes. Only the first image is analysed.",
        "Vision: replay looks up the fingerprint (404 on a miss). Live mode sends redacted text and image; the answer must match the schema, with one repair prompt, then HTTP 502.",
        "Overlay: corner boxes from the model are converted; boxes outside the image, under 0.02% or over 85% of it are dropped. Indicator values are also located on the image by local OCR.",
        "Topology: blast radius is computed by code from the extracted graph (2 hops). The model's own asset list does not override it.",
        "Draft: actions linked to any claim that is not verified are excluded. A CVE that no claim verified is marked UNVERIFIED in the indicator table and the issue.")

    s += [P("6. Data model", H1), P("The model must return one JSON object that validates against schema version 1. Unknown keys are rejected, and the full JSON Schema is part of the system prompt.")]
    s += table([["Object", "Fields", "Constraints"],
        ["IOC", "type, value, evidence_ref, confidence", "ip, domain, hash, cve, process, port, user, path; 0..1"],
        ["VisualFinding", "description, bbox, confidence", "bbox is 4 numbers in 0..1"],
        ["Hypothesis", "id, summary, mitre_attack, confidence, cve_candidates", "0..1"],
        ["Topology", "nodes, edges, compromised", "Edges to unknown nodes are ignored"],
        ["BlastRadius", "assets, edges, isolation_plan", "Recomputed by code; plan is text only"],
        ["Severity", "score, label, rationale", "Computed by code"],
        ["Action", "id, type, text, claim_ids, requires_approval", "patch, config, isolate, investigate"],
        ["Claim", "id, text, kind, needle, citation, verdict", "kind: cve, fixed_version, patch; verdict set by the verifier only"]], [0.18, 0.45, 0.37])

    s += [P("7. Model integration", H1)] + bullets(
        "Direct call to {NEBIUS_BASE_URL}/chat/completions with a Bearer key; no third-party router. Temperature 0.1, 45 s timeout, up to 2 retries.",
        "Values verified live on 22 Dec 2026: base URL https://api.tokenfactory.nebius.com/v1/ and model nvidia/Nemotron-3.5-Super-VL. They are read from .env, never hard-coded.",
        "The redacted image is sent as a base64 PNG data URL.",
        "One observed f01 call: about 9 s and about 6,300 tokens, roughly half of them reasoning tokens. A single observation, not a benchmark.",
        "The system prompt marks everything inside the evidence block as untrusted data and requires every CVE or fixed-version statement to be a claim with an exact needle.",
        "Errors carry the status code and exception type, never the key or the response body.")
    s += [P("7.1 Tiling and replay", H2)] + bullets(
        "Above TILE_MAX_SIDE (2048 px) one overview plus up to 6 overlapping 1280 px tiles are sent; boxes are remapped and de-duplicated. Not yet run live.",
        "Replay entries are keyed by evidence fingerprint. The bundled entries are hand-written placeholders, so the whole flow runs with no keys.")

    s += [PageBreak(), P("8. Grounding and citation verification", H1)]
    s += picture(fig["verifier"], "Figure 3. Two-layer source check and the three verdicts.", max_h=120 * mm)
    s += [P("8.1 Allowlist", H2), P("nvd.nist.gov, cisa.gov, cve.org, mitre.org (any subdomain and path), github.com/advisories/ and "
          "github.com/*/*/security/advisories/. https and port 443 only; no dot segments or encoded slashes. An ordinary GitHub "
          "repository or gist never counts. In replay mode the non-resolvable host replay.invalid is added. The list is a code default.")]
    s += [P("8.2 Matching rules", H2)] + bullets(
        "Case-insensitive; the identifier must not be glued to other characters, so 2.4.1 does not match 2.4.10.",
        "A cve claim is checked on a CVE id. A fixed_version or patch claim must name a CVE, and that CVE must be on the same source page; otherwise it is at most partial.",
        "verified: found on an allowlisted page. partial: found only elsewhere, or CVE condition not met. unverified: not found. Only verified claims can enter the payload.")
    s += [P("Known limit. 'verified' means the identifiers appear on an allowlisted page. It does not check the meaning of the sentence, "
            "so a wrong statement that reuses a version listed on that page (an affected version called 'fixed') could pass. A human reads the draft before approving.")]
    s += [P("8.3 Tavily client", H2)] + bullets(
        "Search with include_domains set to the allowlist hosts, max_results 10; every URL is re-checked in code before Extract (up to 3 pages).",
        "401, 432 and 433 fail fast; 429 and 5xx get one retry. Calls are capped per incident and the key never appears in errors.")

    s += [P("9. Severity scoring", H1), P("Computed by code; the model's severity is ignored and the rationale is always shown.")]
    s += table([["Part", "Weight", "Value"],
        ["Indicator confidence", "40", "40 x highest IOC confidence"],
        ["Verified CVEs", "25", "25 x min(1, verified CVE claims / 2)"],
        ["Blast radius", "20", "20 x min(1, blast-radius assets / 6)"],
        ["Asset criticality", "15", "15 x (low 0.33, medium 0.66, high 1.0); default medium"]], [0.3, 0.12, 0.58])
    s += [P("Labels: low below 25, medium 25-49, high 50-74, critical 75 and above. The weights are heuristics, not calibrated on real incident data.")]

    s += [PageBreak(), P("10. Approval and execution", H1)]
    s += picture(fig["seq"], "Figure 4. Approve and execute sequence.", max_h=115 * mm)
    s += [Spacer(1, 6), Preformatted("signature = HMAC-SHA256(APPROVAL_SECRET, payload_sha256 | nonce | expires_at)\n"
                                     "token = { payload_sha256, nonce, expires_at, signature, approver }", CODE)]
    s += bullets(
        "The analyst submits the payload hash they reviewed; a different hash is refused (409). An approver name is required.",
        "Execute checks signature, stored nonce, expiry, re-hashed payload and repository, then consumes the nonce atomically in SQLite.",
        "Local guard before the token is spent: github/create_issue only, allowlisted repository, length caps, body re-scan.",
        "An incident can be written for real only once; a second approval or execution returns 409 and executions run one at a time. This block is held in memory, like the incidents.",
        "A failed live call spends the token and must be approved again. If it may have reached GitHub, check the repository first.",
        "The audit log chains each entry to the previous hash and is verified on export. It is local, with no external anchor.")

    s += [P("11. Human expert review (Toloka)", H1), P("The human stage for claims that no trusted source supports. The analyst sees "
          "the expert verdicts before approving. It never changes a verifier verdict, the issue draft or any model prompt.")]
    s += bullets(
        "Set TOLOKA_API_KEY and TOLOKA_PIPELINE_ID. Without them the panel says Toloka is not configured.",
        "Download the redacted unverified claims from the app, upload them in Toloka and start the run there.",
        "The app reads the latest run with GET requests only (status, items done, money spent, verdicts, explanations). It cannot start a run or spend money.",
        "The run overview endpoint is marked experimental by Toloka (header Toloka-Experimental: true) and may change.")
    s += [P("11.1 The one trial run, 23 December 2026", H2)]
    s += table([["Test claim (written by the author)", "Expert verdict", "Reason given (summarised)"],
        ["log4j-core 2.14.1 is affected by CVE-2021-44228 (Log4Shell).", "correct", "NVD lists 2.14.1 inside the affected range"],
        ["Version 2.5.0 fixes CVE-2099-1002. (invented CVE)", "incorrect", "No record on NVD or cve.org"]], [0.5, 0.17, 0.33])
    s += [P("Two claims and one expert show that the loop works.")]

    s += [P("12. Security model", H1)]
    s += table([["Threat", "Mitigation", "Residual risk"],
        ["Prompt injection in logs or image text", "Evidence wrapped as untrusted; strict schema; code chooses tools and repository", "The model may still mis-extract; heuristics are English-only"],
        ["Invented CVE or fixed version", "Identifier and CVE must be on an allowlisted page; unverified claims excluded", "Presence is checked, not truth of the sentence"],
        ["Untrusted citation source", "Host and path allowlist, checked twice", "Allowlist is a code default"],
        ["Secrets or PII leaving the machine", "Redaction before egress; issue body re-scanned", "OCR misses; IPv6 not tokenised"],
        ["Unapproved or altered action", "HMAC token bound to payload hash", "No user authentication (single-analyst demo)"],
        ["Replay or double publishing", "Single-use nonce; one real write per incident", "The one-write block is lost on restart"],
        ["Write to the wrong repository", "ALLOWED_REPOS checked twice; dry-run default", "Composio GitHub scopes are broad: use a test account"],
        ["Third-party text from reviewers", "Displayed only; never fed to the model or the verdict", "A reviewer can be wrong"],
        ["Credential leakage", "Keys hidden from repr and errors; pre-publication scan of tree and history", "None known"]], [0.27, 0.43, 0.3])
    s += [P("Before publishing: python scripts/check_public_ready.py must print OK.")]

    s += [PageBreak(), P("13. HTTP API", H1), P("Errors are JSON with an 'error' field.")]
    s += table([["Method and path", "Purpose", "Notable responses"],
        ["GET /healthz", "Version, mode, dry_run, configured keys", "200"],
        ["GET /api/v1/fixtures", "List bundled cases", "200"],
        ["POST /api/v1/incidents", "Create from files (1-6) or a fixture", "400, 404, 413, 415, 422, 502, 503"],
        ["GET /api/v1/incidents/{id}", "Incident result", "404"],
        ["GET /api/v1/incidents/{id}/image", "Redacted image", "404"],
        ["GET /api/v1/incidents/{id}/events", "Server-sent stage events", "event stream"],
        ["POST /api/v1/incidents/{id}/approve", "Body {payload_sha256, approver}; returns token", "400, 409"],
        ["POST /api/v1/incidents/{id}/execute", "Execute the approved payload", "409, 422, 501, 502"],
        ["GET /api/v1/expert-review", "Latest Toloka run, or configured: false", "502"],
        ["GET /api/v1/incidents/{id}/expert-claims.jsonl", "Redacted unverified claims", "404"],
        ["GET /api/v1/audit/{id}", "Audit entries and chain check", "200"],
        ["GET /", "Single-page UI", "200"]], [0.45, 0.35, 0.2])

    s += [P("14. Configuration and running", H1)]
    s += table([["Variable", "Default", "Meaning"],
        ["REPLAY_MODE / DRY_RUN", "true / true", "Cached responses; never write to GitHub"],
        ["NEBIUS_API_KEY, _BASE_URL, _MODEL", "empty", "All three needed for live mode"],
        ["TAVILY_API_KEY", "empty", "Live grounding"],
        ["COMPOSIO_API_KEY, COMPOSIO_USER_ID", "empty / qubro-secops-demo", "Project key with Write permission; Tool Router user"],
        ["ALLOWED_REPOS", "empty", "owner/repo allowlist; a test repository only"],
        ["TOLOKA_API_KEY, TOLOKA_PIPELINE_ID", "empty", "Expert review panel"],
        ["APPROVAL_SECRET, APPROVAL_TTL_SECONDS", "random / 600", "Token key and lifetime"],
        ["REDACT_IPS", "public", "public, all or none"],
        ["ALLOW_UNREDACTED_IMAGES", "false", "Override when OCR is unavailable"],
        ["REPLAY_RECORD", "false", "Recorder, not yet wired to the API"],
        ["TILE_MAX_SIDE, TILE_SIZE, TILE_OVERLAP, TILE_MAX", "2048, 1280, 0.15, 6", "Tiling"],
        ["DATA_DIR", "./data", "approvals.db and audit.jsonl"],
        ["PUBLIC_DEMO, DEMO_DAILY_LIMIT", "false / 20", "Login-free hosted demo and its daily live-run cap"]], [0.45, 0.22, 0.33])
    s += [Preformatted("cp .env.example .env && docker compose up --build     # replay, no keys\n"
                       "bash run.sh replay        # without Docker, opens Chrome\n"
                       "bash run.sh               # live Nebius + Tavily, dry-run\n"
                       "python scripts/smoke_nebius.py | smoke_tavily.py | smoke_composio.py | smoke_toloka.py", CODE)]

    s += [P("14.1 Public demo mode", H2), P("PUBLIC_DEMO=true makes a login-free hosted demo. It is deployed on Render (Docker, free plan).")]
    s += bullets(
        "Bundled cases only; uploads are refused. GitHub writes are off: dry-run is forced and the Composio key is dropped.",
        f"At most DEMO_DAILY_LIMIT live runs a day (default 20, UTC day). Source lookups are cached; {2} live runs at most in parallel.",
        "When the cap is reached, or Nebius or Tavily fails, the answer comes from replay and the page shows a REPLAY banner with the reason.",
        "GET /healthz reports public_demo, live_available, live_runs_today and live_daily_limit.",
        "Counters, the cache and incidents are held in memory; only the last 50 incidents are kept.")

    s += [P("15. Testing and benchmark", H1), P("205 tests (pytest) and ruff. External services are mocked, and tests never read a real .env. "
          "Areas: verifier and allowlist, redaction, upload validation, pipeline and API for every bundled case, approval (replay, "
          "expiry, tampering, concurrency), single publishing, audit chain, clients, tiling, Toloka reader, publication scanner.")]
    s += [P("21 synthetic cases live in fixtures/cases/, including fake CVE, wrong fixed version, version boundary (2.4.1 vs 2.4.10), "
            "untrusted source, two prompt injections, secrets, a benign case, a large screenshot (f17) and f21, an invented log naming the real Log4Shell CVE.")]
    s += [P("python bench/run_bench.py writes bench/metrics.json. In replay mode the model output is a placeholder written from the same "
            "ground truth, so it checks the pipeline only.")]

    s += [P("16. Limitations and next steps", H1)] + bullets(
        "Wire the recorder, record live responses for the 21 cases, then run the benchmark on them.",
        "Tiling has not been run against the real model.",
        "Only the first image of an incident is analysed; only IPv4 is tokenised; injection heuristics are English-only.",
        "Single analyst and single process: no user authentication; incidents, the one-write block and demo counters are lost on restart.",
        "One action type (GitHub issue). Isolation and patch steps are text only.",
        "The Toloka loop is manual on the upload side and has been run once.")

    s += [P("Appendix A. Repository layout", H1), Preformatted(
        "app/        main.py pipeline.py schemas.py config.py demo.py\n"
        "  ingest/   validator.py redactor.py injection.py\n"
        "  core/     approval.py audit.py verifier.py overlay.py locate.py graph.py scoring.py tiling.py\n"
        "  clients/  nebius.py tavily.py composio_gh.py toloka.py\n"
        "  replay/   player.py recorder.py\n"
        "  ui/       index.html app.js logo.png favicon.png\n"
        "fixtures/   generate.py manifest.json cases/ (21) replay_cache/\n"
        "bench/      run_bench.py\n"
        "scripts/    smoke_*.py check_public_ready.py\n"
        "tests/      pytest suite\n"
        "docs/       this PDF, deck, diagrams/, build/, notes", CODE)]
    s += [P("Appendix B. Version history", H1)]
    s += table([["Version", "Change"], ["v1-v4", "Skeleton, hardening, branding, adversarial fixtures and tiling"],
        ["v5-v9", "Tavily and Composio wired; strict allowlist; first live Composio write; test isolation; publication scanner"],
        ["v10-v11", "System documentation and pitch deck"], ["v12-v14", "First live Nebius runs; schema in prompt; box and verifier fixes"],
        ["v15-v18", "Progress spinner, click-to-locate, false 'verified' fixed, run.sh, stronger redaction"],
        ["v19-v20", "Royal yellow theme"], ["v21-v23", "Code-computed blast radius; Log4Shell case; one real publish per incident"],
        ["v24-v25", "Read-only Toloka panel and claim export; experimental header fix"],
        ["v26", "Documentation and deck brought up to date"],
        ["v27", "Toloka presented as the human expert stage; Toloka added to the banner"],
        ["v28-v29", "Reviewer documentation"], ["v30", "Public demo mode and Render deployment files"],
        ["v31-v38", "Video and demo links, partner names up front, evidence screenshots, clean-up"],
        ["v39", "This document and the deck brought up to date"]], [0.15, 0.85])
    s += [P("Appendix C. Glossary", H1)]
    s += table([["Term", "Meaning"], ["IOC", "Indicator of compromise"], ["Blast radius", "Assets within N graph hops of a compromised node"],
        ["Needle", "The exact identifier a claim must find in a source"], ["Grounding", "Fetching external sources so a claim can be checked"],
        ["Replay mode", "Running from cached responses instead of live services"], ["Trusted zone", "The machine running the app"]], [0.2, 0.8])
    return s


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        fig = render_diagrams(Path(tmp))
        doc = Doc(str(OUT), pagesize=A4, title=f"Qubro SecOps Agent - System Documentation ({VERSION})",
                  author="Hasrizal Husin", subject="Architecture, data flow and technical reference")
        frame = Frame(18 * mm, 16 * mm, W, A4[1] - 32 * mm, id="f", leftPadding=0, rightPadding=0)
        doc.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=footer)])
        doc.multiBuild(story(fig))
    print(OUT)


if __name__ == "__main__":
    main()
