# Live integration notes (Tavily, Composio)

Written Dec 2026. Read this before the first live run. Nothing here has been run against the real
services from this project yet; that is what the two smoke scripts are for.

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
  structures for `GITHUB_*` slugs, `html_url`, `number`, so small shape changes should not break it, but this is untested).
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
4. Only after step 3 works, set `DRY_RUN=false` for the app. The header will still say "wired, untested" until the code is changed to record a successful run.

## Safety rules enforced in code

- Dry-run is the default and never imports the Composio SDK or touches the network.
- A live write needs `DRY_RUN=false`, a Composio key, a non-empty `ALLOWED_REPOS` containing the repo, and a valid human approval.
- Local rules run before the one-time approval token is spent, so a refusal can be fixed and retried.
- A live call that fails spends the token: it must be re-approved, never silently retried (avoids double issues).
- The issue body is re-scanned; if anything would still be redacted (secrets, emails, public IPs) the write is refused.
- Error messages carry the exception type only, never its text (SDK errors can echo credentials).
