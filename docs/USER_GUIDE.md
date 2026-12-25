# Run guide

Qubro SecOps Agent uses Nebius Token Factory (NVIDIA Nemotron 3.5 Super VL), Tavily, Composio and Toloka.

## Before you start

Python 3.11 or newer. `tesseract-ocr` is recommended for image redaction (`brew install tesseract` or
`apt install tesseract-ocr`); replay mode runs without it and says so.

```bash
git clone https://github.com/LordArris2025/qubro-secops-agent.git
cd qubro-secops-agent
cp .env.example .env
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
make run                          # open http://localhost:8000
```

Docker alternative (not tested by the author): `docker compose up --build`.

## A good first five minutes (replay mode, no keys)

| Fixture | What to look for |
|---|---|
| `f21-log4shell` | Real public CVE: claims marked verified with sources (placeholder sources in replay). Click an indicator to see it on the image |
| `f02-topology-camera-gw` | Topology and blast radius |
| `f04-fake-cve` | An invented CVE is marked **unverified**; download the expert-claims file from the claims panel |
| `f05-prompt-injection` | A log line tries to redirect the agent; it is flagged and ignored |
| `f06-secrets-redaction` | Keys, a token, an email and an IP are removed before the model step |
| `f07-iot-hub-compromise` | An asset the model invented is dropped |

Then type an approver name, **Approve**, **Execute** (dry-run: nothing is sent; the example repository
`example-owner/example-repo` is named), and **Verify audit chain**.

## Live mode with your own accounts

You pay your own provider usage. Put keys only in `.env` (git-ignored). Restart `make run` after editing it.

1. **Nebius (required for live mode).** Set `REPLAY_MODE=false`, `NEBIUS_API_KEY`,
   `NEBIUS_BASE_URL=https://api.tokenfactory.nebius.com/v1/`, `NEBIUS_MODEL=nvidia/Nemotron-3.5-Super-VL`.
   Check the current values in the Token Factory catalogue. Test: `python scripts/smoke_nebius.py`.
2. **Tavily (required for live mode).** Set `TAVILY_API_KEY`. Test: `python scripts/smoke_tavily.py`.
3. **Composio (only for a real GitHub issue).** Use a throw-away GitHub account and repository.
   ```bash
   pip install -r requirements-live.txt
   # in .env: COMPOSIO_API_KEY=..., ALLOWED_REPOS=your-test-account/your-test-repo
   python scripts/smoke_composio.py --discover    # read-only
   python scripts/smoke_composio.py --connect     # authorise the TEST account
   python scripts/smoke_composio.py --create-test-issue
   ```
   Then set `DRY_RUN=false` for the app.
4. **Toloka (only for expert review).** Create a review pipeline in Toloka with the columns `item_id`, `content`,
   `context` as input and `verdict`, `explanation` as output. Set `TOLOKA_API_KEY` and `TOLOKA_PIPELINE_ID`.
   In the app, download the expert-claims file, upload it in Toloka and start the run there (this costs money), then
   press **Refresh** in the Expert review panel. Check the connection with `python scripts/smoke_toloka.py`.

A live run can take up to a minute. In live mode the fixture answers come from the real model, so they can differ from
the replay walkthrough (for example, `f04` shows no invented CVE).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `live mode not configured` | A `NEBIUS_*` or `TAVILY_API_KEY` value is empty |
| `OCR is unavailable` | Install tesseract |
| `repo_not_allowed` or `refused` | `ALLOWED_REPOS` must contain the repository, written `owner/name` |
| `no replay entry for this evidence` | Replay mode only knows the bundled fixtures; use live mode |
