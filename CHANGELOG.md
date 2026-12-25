# Changelog

Versions are whole numbers (v1, v2, v3 ...). Every change bumps `VERSION`, this file and the zip name.

## v41

- README: the problem and the Citation Verifier stated near the top.

Not changed: application code, tests, PDF, deck.

## v40

- README: new section on how NVIDIA Nemotron and Nebius Token Factory are used.

Not changed: application code, tests, PDF, deck.

## v39

- System documentation PDF and pitch deck brought up to date: hosted demo, public demo mode, 205 tests, live
  evidence screenshots.

Not changed: application code, tests, fixtures, video.

## v38

- Removed `docs/demo-script.md` (internal recording notes).

Not changed: application code, tests, fixtures, other documentation.

## v37

- Documentation: two screenshots of the trial run in Toloka Platform, in `docs/evidence/`.

Not changed: application code, PDF, deck.

## v36

- Documentation: screenshots of the Toloka expert review panel and of a live run on the hosted demo, in
  `docs/evidence/`, linked from the README and JUDGES.

Not changed: application code, PDF, deck.

## v35

- Documentation: shorter status and limits wording. No accuracy figures are given anywhere.

Not changed: application code, PDF, deck.

## v34

- Documentation: live-run status now states what was shown (the integration works end to end) and states once that
  these runs are not an accuracy benchmark.

Not changed: application code, PDF, deck.

## v33

- Documentation: Nebius, NVIDIA Nemotron, Tavily, Composio and Toloka named at the start of the README (with a
  "Built with" table) and at the top of the other reviewer documents.

Not changed: application code, PDF, deck.

## v32

- Documentation: link to the hosted demo. The Docker build and deployment on Render work, and one live run with real
  keys was checked by the author (25 Dec 2026).

Not changed: application code, PDF, deck. `docker compose` is still untested.

## v31

- Documentation: link to the demo video in README, JUDGES and the compliance table.

Not changed: application code, PDF, deck.

## v30

Public demo mode, so that the app can be hosted with no login.

- New: `PUBLIC_DEMO`, `DEMO_DAILY_LIMIT`: fixtures only, no GitHub writes, daily cap on live runs, labelled replay
  when the cap is reached or Nebius / Tavily fails, cached source lookups.
- New: `render.yaml`, `.dockerignore` (keeps `.env` out of images), `docs/DEPLOY.md`.
- `HEAD /healthz` and `live_available` for uptime monitors; a live run no longer blocks other requests.
- UI: a REPLAY banner on every replay answer.

Not changed: live write rules outside the demo, PDF, deck and video (they describe v27). Not tested: Docker build,
Render deployment, and the demo with real keys.

## v29

Documentation for first-screening reviewers.

- New: `JUDGES.md`, `docs/COMPLIANCE.md`, `docs/ARCHITECTURE.md`, `docs/USER_GUIDE.md`, `docs/README.md`,
  `docs/SUBMISSION_TEXT.md`, `PRIVACY.md`, `THIRD_PARTY.md`.
- New: `docs/evidence/` with a saved live Nemotron answer for fixture f01, with its limits stated.
- README: reviewer links, audience, Nebius use; live-mode steps moved to the run guide and now cover Composio and Toloka.
- Test: relative links in the documentation must resolve.

Not changed: application code, the PDF, the deck and the video (they describe v27).

## v28

- Fixed: on a fresh clone (empty `ALLOWED_REPOS`), Execute failed with `repo_not_allowed`. In dry-run only, an empty allowlist now uses `example-owner/example-repo`. With `DRY_RUN=false` an empty allowlist still refuses every write. Two tests added (196).

Not changed: live write rules, PDF, deck and video (they still describe v27). `docker compose` was not tested.

## v27

- Toloka is presented as the human expert stage of the solution, no longer as an optional extra (README, PDF, diagrams, deck).
- Banner: "Toloka expert review" added.

Not changed: app code. Uploading claims and starting a Toloka run are still manual, and approval does not wait for a review.

## v26

Documentation brought up to date. No application code changed.

- System Documentation PDF rebuilt for v26 (14 pages): live status of each integration, Toloka, current verifier rules, API and configuration. Its generator is now in the repo (`docs/build/build_pdf.py`).
- Pitch deck rebuilt in the royal yellow theme with new replay screenshots, current status and a Toloka slide (12 slides).
- Diagrams updated (Toloka, fixed-version rule, one publish per incident) and recoloured. Banner and logo in `docs/assets` recoloured to match.
- README status and live-integration notes updated: the Toloka live read succeeded (owner's machine, 24 Dec 2026), superseding the note in v25.

Not changed: app code, tests, fixtures. No accuracy claim.

## v25

- Fixed `HTTP 400` from the Toloka reader: the run overview endpoint requires the `Toloka-Experimental: true` header. Found on the first live read. Toloka may change that endpoint in any release.
- A Toloka error now names the call that failed.

Not changed: everything else, including read-only behaviour. A successful live read with this fix is not yet confirmed.

## v24

- Optional Toloka integration, read-only. A new panel shows the latest expert review run (status, items done, money spent, verdicts and explanations). The client only sends GET requests, so it cannot start a run or spend money.
- Unverified claims can be downloaded as a JSONL file for manual upload to Toloka. The app sends nothing.
- Expert verdicts never change verifier verdicts or the issue draft.
- `scripts/smoke_toloka.py` checks the connection.

Not changed: verifier, pipeline, approval, fixtures. The response handling is tested with mocked HTTP only and has not yet been confirmed against a finished live run.

## v23

- An incident can be published to GitHub only once. A live run on 2026-12-23 created two issues for one incident: Approve and Execute were used twice, and the app allowed it. A second approval or execution after a real write now returns 409, and executions run one at a time.
- The UI disables Approve after a real write.

Not changed: dry-run can still be repeated; a live call that fails can still be re-approved (if it failed after GitHub accepted it, check the repository before retrying). The block is held in memory, like the incidents themselves.

## v22

- New case `f21-log4shell`: an invented web portal log and dashboard naming the real CVE-2021-44228, so a live run can ground claims in a real source. Its replay response is a synthetic placeholder.
- Demo script shows a green claim with f21.

Known limit: `verified` means the CVE id and the version string appear together on an allowlisted page. It does not check the meaning of the sentence, so a wrong statement that reuses a version listed on that page (for example an affected version called "fixed") could pass.

Not changed: f01-f20 bytes, verifier rules. f21 has not been run live yet.

## v21

- Blast radius is now computed only from the extracted topology (2 hops). Before, the model's own asset list took priority, and a live f02 run counted 7 assets where 2 hops give 6.
- A CVE id that no claim has verified is marked UNVERIFIED in the indicator table and in the issue draft.
- Demo script and README no longer present f04 as a live trap (its evidence names no CVE).
- UI files are served with no-cache and versioned links, so the old logo does not stick.

Not changed: fixtures, verifier rules, severity weights. The isolation plan text still comes from the model.

## v20

- Image evidence is shown with a yellow tint in the browser (CSS only), so no blue remains on screen.

Not changed: evidence files, redaction and what the model receives. Colours inside a screenshot are not true to the original on screen.

## v19

- UI theme changed from blue to royal yellow (page colours, spinner, topology graph).
- Logo and favicon recoloured to match.

Not changed: any app behaviour. The pitch deck and documentation screenshots still show the blue theme.

## v18

Stronger redaction of screenshots.

- Found by probing with small synthetic text: image redaction missed a `Bearer <token>` (patterns were matched word by word) and missed an IP address in dim text on a dark background.
- Patterns now run over whole OCR lines, and OCR runs twice (as is, and on a grey, dark-on-light, 2x copy); anything found by either pass is covered. 4 new tests.
- On fixture f06 the last characters of a token stayed readable where a panel border crossed it. A covered box is now widened sideways until a blank gap.
- `app/core/locate.py` shares the same image preparation.

Not changed: redaction of log text. Image redaction is still best effort: whatever OCR misreads is not covered.

## v17

A false "verified" found in a live run, and a one-command start.

- Bug (owner's live run, 23 Dec 2026): "fixed version is 2.4.1", naming no CVE, was marked `verified` from an unrelated NVD page (CVE-2026-44246) that contains the same version, and entered the issue draft. Now a fixed-version or patch claim must name a CVE, found in the same source; otherwise it is at most `partial` and stays out of the payload. The prompt asks the model to name the CVE. 1 new test.
- New `run.sh`: starts the server (live by default, `replay` optional, dry-run on) and opens Google Chrome when it answers.

Not changed: image redaction. Matching is still on identifiers, not on product names.

## v16

Click an indicator and see where it is on the screenshot.

- Live answers referenced log lines only, so clicking an indicator lit nothing. New `app/core/locate.py` reads the redacted image with local OCR and records where each indicator value appears; the UI highlights that spot and tags the row "on image". No model involved. Indicators seen only in logs, or redacted, have no location.
- 3 new tests.

Not changed: model prompt, verifier, approval. Owner's machine: live approve and dry-run execute through the UI passed on v15 (22 Dec 2026), audit chain verified.

## v15

Show that a run is in progress.

- UI: a spinner overlay with an elapsed-time counter while a run is being processed (a live run showed an unchanged page for more than 30 seconds). Run and Upload are disabled meanwhile. It shows elapsed time only, not a per-stage progress.
- UI: with no topology diagram, the notice says there is no blast radius instead of listing "ungrounded assets removed".

Not changed: pipeline, verifier, API.

## v14

Fixes from the first schema-valid live Nebius runs (owner's machine, 22 Dec 2026, fixture f01).

- Bounding boxes: the model returned corner boxes, which were read as width/height, so boxes were dropped or oversized. The prompt now asks for corners and the client converts them.
- Verifier: a `cve` claim must be checked on a CVE id (one live answer used a bare version number), and a fixed-version or patch claim that names a CVE needs that CVE in the same source.
- Prompt: asks for `evidence_ref` on indicators, tight boxes, and topology only from a topology diagram (the live answers left refs empty and built a topology from a log).
- Smoke script prints each box and why any was dropped.
- README, endpoint notes and the pitch deck now state the live Nebius status. 178 tests.

Not changed: tiled images are not run live, and box references are not yet remapped across tiles. The System Documentation PDF still describes v10. No accuracy claim.

## v13

First live Nebius call: the model answered, but not in our schema.

- Owner's run, 22 Dec 2026: `smoke_nebius.py` reached Token Factory with the redacted screenshot and log; the answer failed schema validation, including after the one repair prompt.
- The system prompt now carries the full JSON Schema (types, enums, required fields) generated from `app/schemas.py`, instead of a short list of key names.
- A schema failure now reports the failing field paths and `finish_reason`; the smoke script saves the model's answer to `data/` (gitignored).

Not changed: the schema itself. A schema-valid live answer has not been seen yet.

## v12

Nebius smoke test, ready for the first live run.

- New `scripts/smoke_nebius.py`: redacts fixture f01 locally, calls Token Factory once, checks the answer against the triage schema and prints counts, latency and usage. It sends nothing if the image cannot be OCR-redacted and never prints the key.
- `NebiusError` now includes the HTTP status code (never the response body).
- `docs/model-endpoint-notes.md`: base URL and model id as published in Nebius documentation (checked 22 Dec 2026), not yet confirmed by a live call.
- 3 new tests with the network mocked.

Not changed: Nebius has still not been run live.

## v11

Pitch deck.

- New `docs/Qubro_SecOps_Agent_Deck.pptx`: 11-slide deck (problem, pipeline, trust zones, evidence overlay, citation verifier, blast radius, safety, partner status, what is proven and what is next). Screenshots are from replay mode (synthetic placeholder responses) and labelled as such. No accuracy claim.
- README status heading bumped and links the deck.

Not changed: application code and tests. Nebius still not run live.

## v10

System documentation.

- New `docs/Qubro_SecOps_Agent_System_Documentation.pdf`: architecture and trust zones, system flow, data model, model integration, grounding and verification, severity formula, approval and execution sequence, security model, HTTP API, configuration, tests, limitations. It states the live-test status of each integration and makes no accuracy claim.
- Diagram sources (Graphviz and Mermaid) in `docs/diagrams/`.
- README links the PDF. No application code changed.

## v9

Pre-publication check and a banner fix.

- New `scripts/check_public_ready.py`: run before making the GitHub repo Public. Scans tracked files **and the whole git history** (a key deleted later is still public) for Tavily/Composio/GitHub/AWS/OpenAI-style keys, private-key blocks, bearer tokens and non-empty `*_API_KEY=`/`*_SECRET=` lines; reports a committed `.env` or runtime data (`approvals.db`, `audit.jsonl`); never prints a matched secret in full. Deliberately fake values in fixtures/tests are recognised by their value (e.g. `AKIAIOSFODNN7EXAMPLE`), not by path, so a real key pasted into a test file is still reported. 5 new tests (clean repo, fake vs real value, secret deleted in a later commit, committed `.env`).
- Banner (`docs/assets/banner.jpg`): the subtitle said "Autonomous Threat & Incident Command Agent", which contradicts the human-in-the-loop design. Now "Human-Approved Threat & Incident Triage Agent".

Not changed: application code.

## v8

Test isolation and secret hygiene, found when the owner ran the suite on a machine with a real `.env`.

- Bug: `app/main.py` builds the app at import time, which loaded the developer's real `.env` (live Tavily/Composio keys) into the test process, so `test_discovery_lists_slugs_and_degrades_without_a_key` failed on any machine with a Composio key. Fixed: `conftest.py` sets `QUBRO_NO_DOTENV=1` before any app import, and an autouse fixture clears every config env var for each test. The sandbox had no `.env`, which is why this was not seen earlier.
- Secret leak: pytest printed the `Settings` object in the failure output, including the Tavily key. Fixed: `nebius_api_key`, `tavily_api_key`, `composio_api_key` and `approval_secret` are `repr=False`; new test proves no secret appears in `repr`/`str`.
- Verified by running the suite with a fake `.env` containing keys (all pass).

Not changed: no behaviour change in the app itself.

## v7

First successful live Composio run.

- Owner's machine, 2026-12-21: `--discover` listed `GITHUB_CREATE_AN_ISSUE` and six more GitHub tools; `--connect` authorised a separate test GitHub account; `--create-test-issue` created issue #1 in the throw-away sandbox repo (`result_type: completed`, issue URL and number returned as expected by `create_issue`). No code change was needed for the write path.
- `/healthz` now reports `composio_live_tested: true`; the UI header says "tested once (test account)". This records the author's run only; the app does not verify it on other machines.
- README and `docs/live-integration-notes.md` updated. Setup note learned the hard way: the SDK needs a **project API key** (`ak_...`) created with **Write All**; the `ck_...` "Sessions & API Key" consumer key and a Read-only project key do not work.

Not changed: Nebius still not run live; replay responses still synthetic placeholders; tiling never run against the real model; the approval-gated app path (`DRY_RUN=false` through the UI) is not yet exercised end to end.

## v6

Stricter citation allowlist, found by the first live Tavily run.

- The live smoke run (owner's machine, Dec 2026) passed, but returned two ordinary GitHub repositories as sources. With `github.com` allowlisted as a whole domain, any user repository could count as a verified citation. Fixed: allowlist entries can now be a domain or domain + path prefix, and `github.com` is limited to `/advisories/` and `/*/*/security/advisories/`.
- `host_allowed` is stricter for every entry: https only, port 443 only, rejects `..`, `.` and encoded `%2e`/`%2f` path tricks, malformed URLs and userinfo tricks; a path rule matches the host exactly (no gist.github.com, raw.githubusercontent.com).
- Tavily gets hosts only (its `include_domains` does not take paths); paths are enforced client-side before extraction, so off-limit pages are never fetched or billed. `max_results` 5 -> 10 at the same credit cost.
- A claim whose text appears only on an untrusted page stays `partial` and is excluded from the payload (tested with the real Log4Shell repo URLs).
- `scripts/smoke_tavily.py` now marks each returned source trusted / NOT trusted.
- Tests: 32 new (allowlist table of allowed and refused URLs, wildcard rules, Tavily end-to-end). Mutation-checked: restoring bare `github.com` makes them fail.

Not changed: Composio and Nebius still not run live; replay responses still synthetic placeholders; tiling never run against the real model. `CITATION_DOMAINS` is still not configurable from `.env` (defaults only).

## v5

Tavily and Composio, wired against the official specs.

- Tavily client rewritten to the published spec (checked Dec 2026): `search_depth=basic`, `/extract` with `format=text`, `failed_results` handled, search snippet used as fallback evidence for the same URL, only https allowlisted hosts are fetched or cited, 429 retried once (Retry-After capped at 5 s), 401/432/433 fail fast, text capped at 200k chars, errors never contain the key. Per-incident call cap kept.
- Composio live path wired through the Tool Router (`composio.create(...)`, `session.execute("GITHUB_CREATE_AN_ISSUE", ...)`, `session.search(...)` for discovery). Signatures verified by installing composio 0.37 and introspecting; the SDK is imported lazily and lives in `requirements-live.txt`.
- Live-write safety, enforced in the client and the API: `DRY_RUN=false` + Composio key + non-empty `ALLOWED_REPOS` containing the repo + human approval; only `github/create_issue`; length caps; the body is re-scanned and refused if anything would still be redacted. Refusals happen BEFORE the one-time token is spent; a failed live call spends it (must be re-approved).
- `/healthz`: `composio_live_wired: true`, `composio_live_tested: false`; the UI header shows "wired, untested".
- New: `scripts/smoke_tavily.py`, `scripts/smoke_composio.py` (read-only discovery, connect a test GitHub account, create one test issue after typing the repo name), `docs/live-integration-notes.md`.
- Tests: mocked-HTTP tests for Tavily (request shape, allowlist, fallbacks, retries, caps, key never leaked), fake-SDK tests for Composio and the API paths. Both allowlist guards were mutation-checked (tests fail when the guard is removed).

Not changed: Nebius client still untested live, nothing here has been run against the real Tavily or Composio service, replay responses still synthetic placeholders, tiling never run against the real model.

## v4

Fixtures, tiling, quieter tests.

- Fixtures 8 -> 20 (`f09`-`f20`): ransomware precursor, credential phishing, web shell, core-switch ARP spoofing (wide blast radius), real CVE with a wrong fixed version, `2.4.1` vs `2.4.10` boundary trap, role-play prompt injection, CVE found only on a non-allowlisted blog (verdict `partial`), a large video-wall screenshot, a benign maintenance case (no payload), credentials in a log, and a real CVE paired with a hallucinated one. `f01`-`f08` and their replay entries are byte-identical to v3.
- Tiling fallback for large screenshots (`app/core/tiling.py`): one downscaled overview plus overlapping full-resolution tiles, boxes remapped to full-image coordinates, overlaps de-duplicated, claims/IOCs/actions merged and re-numbered. Text evidence is sent once (with the overview), not per tile. Controlled by `TILE_MAX_SIDE`, `TILE_SIZE`, `TILE_OVERLAP`, `TILE_MAX` (cost cap). Live mode only; replay is unaffected.
- Tests: 94 (was 60), including tiling plan/remap/merge, a pipeline run through a fake client, and the new fixtures.
- The httpx/Starlette deprecation warning is silenced in pytest.

Not changed: Nebius/Tavily clients still untested live, Composio still dry-run only, replay responses still synthetic placeholders, tiling never run against the real model.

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
