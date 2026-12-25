# Architecture

Qubro SecOps Agent uses Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka.

## Flow

```mermaid
flowchart TD
  A[Screenshot, topology diagram, logs] --> B[Validate: type, size, EXIF strip]
  B --> C[Redact locally: secrets, emails, public IPs, OCR blur]
  C --> D[Nebius Token Factory: Nemotron 3.5 Super VL, strict JSON]
  D --> E[Code: validate schema and boxes, compute blast radius]
  E --> F[Tavily: search and extract from allowlisted sources]
  F --> G[Deterministic Citation Verifier]
  G --> H[Code: severity score, issue draft]
  G -. unsupported claims, exported by hand .-> T[Toloka: human expert review]
  T -. verdicts, read only .-> I
  H --> I[Human approval: HMAC over payload hash, nonce, TTL]
  I --> J[Composio: create GitHub issue, or dry-run]
  J --> K[Hash-chained audit log]
```

The audit log records every stage, not only the last one.

## Where the model sits

The model is one step: it reads the evidence and proposes. It does not choose tools, mark claims as verified, set the
final severity, compute the blast radius, or approve anything.

| Task | Who does it |
|---|---|
| Read screenshot, diagram and logs; propose indicators, boxes, topology, hypotheses, actions, claims | Nemotron 3.5 Super VL |
| Decide whether a claim is supported | Code, against sources retrieved by Tavily |
| Blast radius and severity | Code (NetworkX graph, scoring rules) |
| Judge claims no source supports | Human expert (Toloka) |
| Allow the write | Human analyst |

## Components

| Path | Role |
|---|---|
| `app/main.py` | FastAPI service and UI hosting |
| `app/pipeline.py` | Stage order |
| `app/ingest/` | Upload validation, redaction, prompt-injection heuristics |
| `app/core/` | Verifier, approval, audit, overlay, graph, scoring, tiling |
| `app/clients/` | Nebius, Tavily, Composio, Toloka |
| `app/replay/` | Recorded-response player (and recorder, not yet wired) |

## API

| Method and path | Purpose |
|---|---|
| `GET /healthz` | Mode, dry-run flag, which services are configured (no secrets) |
| `GET /api/v1/fixtures` | Bundled cases |
| `POST /api/v1/incidents` | Upload files or name a fixture; runs the pipeline |
| `GET /api/v1/incidents/{id}` , `/image`, `/events` | Result, redacted image, stage events |
| `POST /api/v1/incidents/{id}/approve` | Issue a one-time approval token for the exact payload hash |
| `POST /api/v1/incidents/{id}/execute` | Dry-run or create the issue |
| `GET /api/v1/incidents/{id}/expert-claims.jsonl` | Unsupported claims, redacted, for Toloka upload |
| `GET /api/v1/expert-review` | Latest Toloka run (read only) |
| `GET /api/v1/audit/{id}` | Audit entries and chain check |

## Trust rules

1. Evidence is untrusted data. Instructions inside it are not followed; model output is accepted only through a schema.
2. A claim is `verified` only if its exact identifier appears in text from an allowlisted HTTPS source; `partial` if only
   elsewhere; otherwise `unverified`. Only verified claims are listed as claims in the issue draft, and an action tied to
   any other claim is dropped. A CVE seen in evidence without support is labelled UNVERIFIED in the indicator list.
3. A human opinion from Toloka never changes a verifier verdict, the draft or a model prompt.
4. Approval is bound to the payload's SHA-256, a nonce and an expiry, and works once.
5. Dry-run is the default. Live writes also need an allowlisted repository.

## Data that leaves the machine (live mode)

| To | What |
|---|---|
| Nebius Token Factory | Redacted text and redacted image |
| Tavily | Claim identifier and claim sentence; source URLs to extract |
| Composio / GitHub | The approved issue (re-scanned for secrets and public IPs first) |
| Toloka | Nothing from the app. The analyst uploads the exported claim file by hand |

More in [PRIVACY.md](../PRIVACY.md).

## When something fails

| Failure | Behaviour |
|---|---|
| Model output does not match the schema | One repair prompt, then the incident fails with an error |
| Model or network error | Retries, then an error; no invented fallback answer |
| Source lookup fails | The claim stays unverified and a warning is shown |
| OCR unavailable in live mode | The image is refused unless explicitly overridden |
| Live GitHub call fails | The approval is spent; a new approval is required, never a silent retry |

## Public demo mode

With `PUBLIC_DEMO=true` the app takes bundled fixtures only, never writes to GitHub, and caps live runs per day. When
the cap is reached or a live service fails, it answers from replay and says so on screen and in the result
(`demo_fallback`). Setup: [DEPLOY.md](DEPLOY.md).

## Testing

`make test` runs 205 tests with mocked external services. `scripts/smoke_*.py` check the live services with your own keys.
`make bench` runs the harness; with placeholder answers it measures plumbing, not model accuracy.

## Known limitations

See [JUDGES.md](../JUDGES.md#honest-limits). Also: only the first image of an upload is analysed; the replay recorder is
not wired into the API; tiling has not been run against the real model.
