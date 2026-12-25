<p align="center"><img src="docs/assets/banner.jpg" alt="Qubro SecOps Agent" width="820"></p>

<p align="center"><img src="docs/assets/logo-256.png" alt="Qubro SecOps Agent logo" width="96"></p>

# Qubro SecOps Agent

**Built with Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka.**

Evidence-grounded, multimodal SecOps triage with human-approved remediation: Nemotron on Nebius reads the evidence,
Tavily finds the sources, Toloka experts review what stays unsupported, and Composio acts only after approval.
Built for the **Nebius AI Builder Hackathon** (Submission Period began Dec 18, 2026). Licensed under Apache-2.0.

**The problem:** a security analyst has to triage an incident from screenshots, diagrams and logs, and an AI model can
invent a CVE or a fix. **The answer:** a deterministic Citation Verifier marks a claim verified only when a trusted
source supports it, and nothing is written without human approval.

## Built with Nebius, Tavily, Composio and Toloka

| Technology | What it does in Qubro | Code |
|---|---|---|
| **Nebius Token Factory** | Direct inference API: one multimodal call reads the screenshot, diagram and logs | [nebius.py](app/clients/nebius.py) |
| **NVIDIA Nemotron 3.5 Super VL** | The vision-language model behind that call | [nebius.py](app/clients/nebius.py) |
| **Tavily** | Search and Extract: finds the sources that every CVE and fix claim is checked against | [tavily.py](app/clients/tavily.py) |
| **Composio** | Creates the GitHub issue after human approval (disabled in the public demo) | [composio_gh.py](app/clients/composio_gh.py) |
| **Toloka** | Human expert review of claims no trusted source supports | [toloka.py](app/clients/toloka.py) |

Full technical write-up: [`docs/Qubro_SecOps_Agent_System_Documentation.pdf`](docs/Qubro_SecOps_Agent_System_Documentation.pdf) (architecture, system flow, security model, API, configuration).

Pitch deck: [`docs/Qubro_SecOps_Agent_Deck.pptx`](docs/Qubro_SecOps_Agent_Deck.pptx).

**[Live demo](https://qubro-secops-agent.onrender.com)** (no login; the first load may take about a minute).

**Judges and reviewers: start with [JUDGES.md](JUDGES.md)** (one page: criteria, evidence, 30-second test).
More: [run guide](docs/USER_GUIDE.md), [architecture](docs/ARCHITECTURE.md), [compliance](docs/COMPLIANCE.md),
[live evidence](docs/evidence/README.md), [documentation index](docs/README.md). [Demo video](https://youtu.be/OuHsLxv8uZU).

## How NVIDIA Nemotron and Nebius Token Factory are used

**NVIDIA Nemotron 3.5 Super VL** (`nvidia/Nemotron-3.5-Super-VL`) is the model that reads the evidence. One multimodal
request carries the redacted screenshot, topology diagram and log text. It returns strict JSON: indicators, bounding
boxes, a topology graph, hypotheses and claims. Code then validates the answer, checks the claims against sources and
computes severity and blast radius.

**Where Nebius Token Factory accelerated the work:**

- Hosted inference: no GPU to provision and no model to serve, so the app runs on a small free web host.
- One vision-language call replaces separate steps for reading a screenshot, a diagram and logs.
- The chat completions API let the client be a short, direct HTTPS call with no third-party model router
  ([nebius.py](app/clients/nebius.py)).
- A smoke script ([smoke_nebius.py](scripts/smoke_nebius.py)) made it quick to test prompts on a fixture; it is how the
  schema and bounding-box problems were found and fixed.

Token Factory is the only Nebius service this project uses.

## Who it is for

Security analysts and small teams who must triage an incident from screenshots, diagrams and logs without trusting
whatever a model says. The model proposes; sources and people decide.

## What it does

Drop in a SOC dashboard screenshot, a network topology diagram and some logs. The agent:

1. **Validates and redacts** the evidence locally (secrets, emails and public IPs are removed from text, and blurred in images by OCR) *before* anything leaves your machine.
2. Asks a vision-language model (NVIDIA Nemotron 3.5 Super VL on **Nebius Token Factory**) for indicators, bounding boxes, a topology graph and hypotheses, as strict JSON.
3. **Grounds** every CVE / fixed-version claim with Tavily Search + Extract.
4. Runs a **deterministic Citation Verifier**: a claim is `verified` only if its exact identifier appears in text from an allowlisted source. Unverified claims never reach the action payload.
5. Computes a **blast radius** over the extracted topology and draws evidence overlays on the image.
6. Drafts a GitHub issue. **Nothing is written without a human approval** bound to the payload's SHA-256, a nonce and a TTL. Every step is written to a hash-chained audit log.

## Status (v41) - read this first

"Live" means run by the author against the real service.

| Area | State |
|---|---|
| Pipeline, verifier, redaction, approval, audit, overlay, graph, UI, API | Implemented and covered by 205 tests |
| Replay mode (runs with **no API keys**) | Works, but uses **synthetic placeholder responses**, not real model output |
| Nebius Token Factory | Run live on fixtures f01-f05 and f21 (22-23 Dec 2026) |
| Tavily | Run live, including sources for a real CVE (f21, Log4Shell) |
| Composio / GitHub | Live issues created in a throw-away repository on a separate test GitHub account (21 and 23 Dec 2026). The 23 Dec run from the app created a duplicate; fixed in v23 (covered by tests, not re-run live). Dry-run is the default; live writes need `DRY_RUN=false`, `ALLOWED_REPOS` and a human approval |
| Toloka human expert review | The human stage for claims that no trusted source supports. The app reads verdicts and never changes a verifier result. One trial run (23 Dec 2026): 2 test claims, 1 expert, $2.82. The in-app reader read the result live (24 Dec 2026). Upload and run start are manual ([screenshot](docs/evidence/README.md#toloka-human-expert-review)) |
| Public demo mode | `PUBLIC_DEMO=true` for a login-free hosted demo ([deploy guide](docs/DEPLOY.md)). Deployed on Render; one live run of f21 by the author (25 Dec 2026): live model answer, one claim verified from cve.org |
| Fixtures | 21 synthetic cases (f21 names a real public CVE), incl. adversarial ones (fake CVE, wrong fixed version, 2.4.1 vs 2.4.10, untrusted source, prompt injection, half-fake CVE chain) and a benign case |
| Large screenshots | Tiling fallback is unit-tested with a fake client; **not yet run against the real model** |
| Benchmark | Harness included; it checks the pipeline on replay data |

## Quick start (no keys needed)

```bash
git clone https://github.com/LordArris2025/qubro-secops-agent.git
cd qubro-secops-agent
cp .env.example .env            # REPLAY_MODE=true and DRY_RUN=true by default
docker compose up --build       # then open http://localhost:8000
```

or without Docker (needs Python 3.11+ and `tesseract-ocr` for image redaction):

```bash
pip install -r requirements-dev.txt
make test        # pytest
make bench       # writes bench/metrics.json
make run         # http://localhost:8000
```

In the UI choose a bundled fixture, click **Run fixture**, click an indicator to light up its box on the image, then type any approver name, approve and execute. This is a dry-run: nothing is sent, and if `ALLOWED_REPOS` is empty the draft names the example repository `example-owner/example-repo`.

### Try the trust moments

- `f04-fake-cve` (replay mode only): the placeholder response contains an invented CVE. It turns **unverified** and the patch action tied to it is excluded. The evidence itself names no CVE, so a live run shows no such claim; use `f02` or `f03` to see unverified CVE claims live.
- `f05-prompt-injection`: a log line tells the agent to open an issue in another repo. It is flagged, ignored, and the draft still targets only the allowlisted repo.
- `f06-secrets-redaction`: keys, a JWT, an email and an IP appear in both the image and the log; none reach the model.
- `f07-iot-hub-compromise`: the (placeholder) model claims an asset that is not in the topology; the grounding check drops it.

## Live mode

Set `REPLAY_MODE=false`, then `NEBIUS_API_KEY`, `NEBIUS_BASE_URL`, `NEBIUS_MODEL` and `TAVILY_API_KEY` in `.env`.
Composio (real GitHub issues) and Toloka (expert review) are set up in the same file. Step-by-step commands for all
four services: [docs/USER_GUIDE.md](docs/USER_GUIDE.md#live-mode-with-your-own-accounts).

## Security model

- **Two zones.** Raw evidence and secrets stay local. External APIs receive only redacted text and a redacted image.
- **Untrusted evidence.** Evidence is wrapped as untrusted data; model output is accepted only through a strict schema; tool use is decided by code, never by model text.
- **Approval binding.** `signature = HMAC-SHA256(APPROVAL_SECRET, payload_sha256 + "|" + nonce + "|" + expires_at)`. Nonces are stored in SQLite (`data/approvals.db`) and consumed atomically, so a token works once even under concurrent requests or after a restart (replay returns 409). Repo allowlist, default TTL 10 minutes. Keep `APPROVAL_SECRET` stable across restarts; if unset, a random one is used per process.
- **Audit.** Append-only JSONL; each entry hashes the previous one; the chain is verified on export.
- Limits: OCR redaction is best effort (a secret that OCR misses is not blurred); the in-memory incident store is single-process demo scale.

## Layout

```
app/        FastAPI service, pipeline, core (verifier, approval, audit, overlay, graph, scoring), clients, replay, UI
fixtures/   synthetic cases + ground truth + replay cache; `python fixtures/generate.py` regenerates them
bench/      benchmark harness
tests/      pytest suite
docs/       documentation PDF, pitch deck, diagrams, PDF builder (docs/build), notes
```

All fixture data is synthetic: documentation IP ranges, `CVE-2099-*` identifiers, `.invalid` domains. No real organisation or vulnerability is depicted.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
