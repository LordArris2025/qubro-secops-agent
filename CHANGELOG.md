# Changelog

Versions are whole numbers (v1, v2, v3 ...). Every change bumps `VERSION`, this file and the zip name.

## v3

Branding.

- Logo (shield-and-eye emblem), favicon and banner added under `docs/assets/` and `app/ui/`; used in the UI header, browser tab icon and README.
- Image source: provided by the project owner (original artwork for this project).

Not changed: code behaviour. Nebius/Tavily clients still untested live, Composio still dry-run only, replay responses still synthetic placeholders, tiling fallback still not implemented.

## v2

Pre-lock hardening (review of v1).

- Approval token: one canonical formula everywhere, `HMAC-SHA256(APPROVAL_SECRET, payload_sha256 + "|" + nonce + "|" + expires_at)`.
- Single-use nonces are now stored in SQLite (`data/approvals.db`) and consumed with one atomic `UPDATE ... WHERE used_at IS NULL`, so a replay returns HTTP 409 even under concurrent requests and after a restart. v1 kept nonces in memory only.
- Tests: signature formula, restart persistence, 8-thread race (the test was mutation-checked: it fails if the atomic guard is removed), unknown-nonce rejection.
- Tests that the Nebius base URL and model id are never guessed: empty by default, live mode refuses to start unless all three Nebius values are set.
- Benchmark: `overlay_hit_rate` is informational. It is not a Day 2 gate; the Day 2 go/no-go is a recorded decision (see docs/model-endpoint-notes.md).
- Test suite: 60 tests (was 51).

Not changed: Nebius/Tavily clients still untested live, Composio still dry-run only, replay responses still synthetic placeholders, tiling fallback for large screenshots still not implemented.

## v1

Initial skeleton, built for the Nebius AI Builder Hackathon (Submission Period starts Dec 18, 2026).

- Ingest guards: upload validation (magic bytes, size, dimensions), EXIF strip, SHA-256 fingerprint.
- Redaction: regex redaction for secrets and PII in text, optional OCR-based image blur, IP tokenisation.
- Prompt-injection heuristics; evidence is always treated as untrusted data.
- Pipeline: ingest, redact, vision/IOC, overlay validation, topology blast radius, grounding, citation verifier, severity score, payload draft.
- Citation Verifier (deterministic): `verified` / `partial` / `unverified`; unverified claims never enter the action payload.
- Approval Gate: HMAC token bound to the payload SHA-256, nonce, TTL, single use, repo allowlist.
- Hash-chained audit log.
- Replay mode with **synthetic placeholder** responses so the project runs with no API keys.
- Nebius Token Factory and Tavily client adapters written but **not yet tested against the real endpoints**.
- Composio live adapter **not wired yet** (dry-run only).
- 8 synthetic fixtures (of 20 planned), benchmark harness, pytest suite.
- FastAPI service and minimal web UI (image overlay, blast-radius graph, verdict badges, approval flow).

Known schema note: the triage JSON adds a `topology` field (nodes, edges, compromised) beyond the proposal PDF v4.
