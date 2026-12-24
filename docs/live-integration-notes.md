# Live integration notes (Tavily, Composio, Toloka)

Written Dec 2026. Read this before the first live run. Tavily: one live smoke run passed on the
owner's machine (3 sources, verdict `verified` from cve.org). Composio: run live (21 and 23 Dec 2026, test repository).
Toloka: one trial run and a live read (23-24 Dec 2026). The smoke scripts repeat the checks.

## What was checked against official sources

| Item | Source | Result |
|---|---|---|
| Tavily `/search` body: `query`, `max_results` (0-20), `include_domains` (max 300), `search_depth` | Tavily OpenAPI spec (docs.tavily.com) | Client sends exactly these |
| Tavily `/extract` body: `urls` (1-20), `extract_depth`, `format`; response `results[].raw_content` and `failed_results[]` | same | Client uses `raw_content`, falls back to the search snippet for failed URLs |
| Tavily auth: Bearer token; errors 401, 429 (Retry-After), 432/433 (limits) | same | 429 retried once (wait capped at 5 s); 401/432/433 fail fast |
| Composio SDK: `Composio(api_key=)`, `composio.create(user_id=, toolkits=[...])`, `session.search(query=)`, `session.execute(tool_slug, arguments=)`; success = `result_type == "completed"` | composio 0.37, signatures read by introspection | Client uses exactly these |
| GitHub tool `GITHUB_CREATE_AN_ISSUE`: required `owner`, `repo`, `title`; optional `body`, `labels`, `assignees` | Composio docs (v3 GitHub toolkit page) | Client sends owner/repo/title/body/labels |

## Not verified

- The exact JSON shape returned by `session.search` and by a completed `execute` (the client searches nested
  structures for `GITHUB_*` slugs, `html_url`, `number`, so small shape changes should not break it, and the live run on 2026-12-21 returned `result_type: completed` with `issue_url` and `issue_number`).
- Free-tier limits and whether `labels` needs push access on your test repo (Composio notes labels/assignees may require it).
- Real latency and cost.

## First live run (about 10 minutes)

1. Copy `.env.example` to `.env` and fill in only what you need. `.env` is gitignored; never paste keys into chat or commits.
2. Tavily: set `TAVILY_API_KEY`, then `python scripts/smoke_tavily.py`. Expected: a verdict of `verified` from an allowlisted domain.
3. Composio:
   - `pip install -r requirements-live.txt`
   - Set `COMPOSIO_API_KEY`, `ALLOWED_REPOS=<test-account>/<test-repo>` (a throw-away repo).
   - `python scripts/smoke_composio.py --discover` (read-only).
   - `python scripts/smoke_composio.py --connect`, open the link, authorise the **test** GitHub account.
   - `python scripts/smoke_composio.py --create-test-issue` (writes one issue after you type the repo name).
4. Only after step 3 works, set `DRY_RUN=false` for the app. The header says "tested once (test account)" because the author ran step 3 successfully on 2026-12-21; your own run is not recorded by the app.

## Safety rules enforced in code

- Dry-run is the default and never imports the Composio SDK or touches the network.
- A live write needs `DRY_RUN=false`, a Composio key, a non-empty `ALLOWED_REPOS` containing the repo, and a valid human approval.
- Local rules run before the one-time approval token is spent, so a refusal can be fixed and retried.
- A live call that fails spends the token: it must be re-approved, never silently retried (avoids double issues).
- The issue body is re-scanned; if anything would still be redacted (secrets, emails, public IPs) the write is refused.
- Error messages carry the exception type only, never its text (SDK errors can echo credentials).

## Citation allowlist (v6)

`github.com` is **not** allowed as a whole domain any more. The first live Tavily run returned two ordinary GitHub
repositories as "sources"; with a bare `github.com` entry any user repo could have counted as a verified citation.
Defaults now allow only `github.com/advisories/` and `github.com/*/*/security/advisories/` (plus nvd.nist.gov, cisa.gov,
cve.org, mitre.org). Rules: https only, port 443 only, no `..` or encoded slashes, `*` = exactly one path segment, a
path rule matches the host exactly (no gist.github.com, no raw.githubusercontent.com). Tavily only accepts domains, so
`include_domains` gets the hosts and the paths are enforced client-side before anything is extracted.
Side effect to watch: the search may now return fewer usable GitHub hits; `max_results` was raised to 10 (same credit cost).

## Before making the repo Public

```bash
python scripts/check_public_ready.py   # must print OK
```

If it reports a secret in history, revoke that key at the provider first; deleting the file does not remove it from history.

## Toloka (human expert review)

1. Set `TOLOKA_API_KEY` and `TOLOKA_PIPELINE_ID` in `.env`.
2. `python scripts/smoke_toloka.py` prints the latest review run. It only sends GET requests.
3. The run overview needs the header `Toloka-Experimental: true`; Toloka may change that endpoint.
4. Uploading claims and starting a run are done by hand in Toloka, and cost money.
