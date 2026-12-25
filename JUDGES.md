# Qubro SecOps Agent: one page for judges and reviewers

**Built with Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka.**

| | |
|---|---|
| Project | Qubro SecOps Agent: evidence-grounded, multimodal SecOps triage with human-approved remediation |
| Hackathon | Nebius AI Builder Hackathon |
| Source code and licence | This repository, [Apache-2.0](LICENSE) |
| Demo video (under 3 minutes) | https://youtu.be/OuHsLxv8uZU |
| Live demo | https://qubro-secops-agent.onrender.com . No login, first load may take about a minute; bundled cases only; live runs are capped per day, then labelled replay |
| How to run | Local. No API key needed for replay mode: [30-second way to try it](#30-second-way-to-try-it) |
| Nebius product | Token Factory (direct API), model `nvidia/Nemotron-3.5-Super-VL` |
| Partner tools | **Tavily** (sources), **Composio** (approved GitHub action), **Toloka** (human expert review) |

A security analyst has a dashboard screenshot, a network diagram and some logs, and must decide what happened and
what to do. A language model can read all of it, but can also invent a CVE, a fixed version or an asset. Qubro lets
the model **propose** and lets code and people **decide**: claims are checked against trusted sources, unsupported
claims go to a human expert, and nothing is written to GitHub without a signed human approval.

## 30-second way to try it

**Fastest:** open the [live demo](https://qubro-secops-agent.onrender.com), pick `f21-log4shell`, click **Run fixture**. It calls Nemotron and Tavily live
unless a REPLAY banner says otherwise. Or run it yourself:

```bash
git clone https://github.com/LordArris2025/qubro-secops-agent.git
cd qubro-secops-agent
cp .env.example .env              # replay mode and dry-run are the defaults
pip install -r requirements-dev.txt
make run                          # http://localhost:8000
```

Pick `f21-log4shell`, click **Run fixture**, click an indicator, type an approver name, **Approve**, **Execute**,
**Verify audit chain**. Nothing is sent anywhere. Full walkthrough and live mode with your own keys:
[docs/USER_GUIDE.md](docs/USER_GUIDE.md).

**What replay mode is:** model answers and sources are hand-written placeholders, so **no Nebius or Tavily call is made**.
It shows the pipeline, verifier, redaction, approval and audit. To see Nebius at work, use live mode or read the
[saved live answer](docs/evidence/README.md).

## How Nebius is used

One multimodal request to Token Factory's `/chat/completions` carries the redacted log text and the redacted screenshot.
`nvidia/Nemotron-3.5-Super-VL` returns strict JSON: indicators, bounding boxes on the image, a topology graph from the
diagram, hypotheses, recommended actions and verifiable claims. Invalid JSON gets one repair prompt. Large images are
split into an overview plus tiles (unit-tested only, not yet run live).

| Where to look | File |
|---|---|
| Direct client, no third-party router | [`app/clients/nebius.py`](app/clients/nebius.py) |
| Where the pipeline calls it | [`app/pipeline.py`](app/pipeline.py), stage "VISION + IOC" |
| Live smoke test | [`scripts/smoke_nebius.py`](scripts/smoke_nebius.py) |
| A real answer and its limits | [`docs/evidence/`](docs/evidence/README.md) |
| What was verified about the endpoint | [`docs/model-endpoint-notes.md`](docs/model-endpoint-notes.md) |

Without the model there is no reading of screenshots or diagrams: it is the part that turns pixels and raw logs into
structured findings.

## Partner tools

| Tool | Job in the solution | Code | Status |
|---|---|---|---|
| Tavily | Finds and extracts sources for each CVE / fixed-version claim, from allowlisted domains only | [`app/clients/tavily.py`](app/clients/tavily.py) | Run live, including Log4Shell |
| Composio | Creates the GitHub issue, only after human approval | [`app/clients/composio_gh.py`](app/clients/composio_gh.py) | Run live on a test account and test repository |
| Toloka | Human expert review of claims no trusted source supports | [`app/clients/toloka.py`](app/clients/toloka.py) | One trial run, read live by the app. Upload and run start are manual |

## The judging criteria and where to look

| Criterion | Short answer | Evidence |
|---|---|---|
| Technological implementation | A typed pipeline around one multimodal call: local redaction, schema validation and repair, deterministic citation verifier, computed blast radius, HMAC approval bound to the payload, hash-chained audit, 205 automated tests | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [`app/`](app), [`tests/`](tests) |
| Presentation and documentation | This page, run guide, architecture, compliance table, deck, PDF, diagrams | [docs/README.md](docs/README.md) |
| Potential impact | For security analysts and small teams without a large SOC: faster first triage without trusting unsupported claims. Time saved has **not** been measured | [README.md](README.md#who-it-is-for) |
| Quality of the idea | The model is never the authority: sources decide "verified", people decide the rest and every action | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#trust-rules) |

Every hackathon requirement with its status: [docs/COMPLIANCE.md](docs/COMPLIANCE.md).

## What is real and what is simulated

| Part | State |
|---|---|
| Redaction, verifier, severity, blast radius, overlay, approval, audit | Real code, runs in every mode |
| Evidence (screenshots, diagrams, logs) | Synthetic. One case names a real public CVE (Log4Shell) |
| Model answers and sources in replay mode | Hand-written placeholders |
| Model answers and sources in live mode | Real Nebius and Tavily calls |
| GitHub write | Dry-run by default. Real only with your key, an allowlisted repository, `DRY_RUN=false` and approval |
| Toloka verdicts | Real human review when you run a Toloka pipeline; the app only reads it |

## Honest limits

- Model accuracy is **not measured**. The benchmark harness currently measures pipeline plumbing on placeholder answers.
- Live runs covered a few synthetic cases, not real incidents. This is a prototype, not a production system.
- OCR redaction of images is best effort.
- Incidents are held in memory in a single process; there is no user login or role system.
- `docker compose` is provided but has not been tested by the author.
- No penetration test was done.
