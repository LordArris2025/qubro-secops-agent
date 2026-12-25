# Deploying the public demo on Render

The demo is optional: the repository with its [run guide](USER_GUIDE.md) is enough to test the project.

## What the public demo does

| | |
|---|---|
| Login | None |
| Input | Bundled fixtures only; uploads are refused |
| GitHub writes | Disabled (dry-run forced, Composio key ignored) |
| Live runs | Up to `DEMO_DAILY_LIMIT` per UTC day (default 20), two at a time |
| Limit used up, or Nebius / Tavily failing | Replay answer, labelled REPLAY on screen. Live is tried again on the next run |
| Source lookups | Cached per fixture while the server runs, to save Tavily credits |
| Memory | Last 50 incidents. Counter, cache, incidents and audit log are lost on restart |

## Steps

1. Push the repository to GitHub.
2. In Render: **New > Blueprint**, connect GitHub (give access to this repository only) and select it. Render reads
   [`render.yaml`](../render.yaml).
3. Type the secret values in the Render form: `NEBIUS_API_KEY`, `TAVILY_API_KEY`, and optionally `TOLOKA_API_KEY`
   and `TOLOKA_PIPELINE_ID`. Never commit them.
4. Apply and wait for the build. Open `https://<your-service>.onrender.com/healthz`: it should show
   `"public_demo":true` and `"live_available":true`.
5. Open the app, run `f21-log4shell`, and check that no REPLAY banner appears.

## Keeping an eye on it

A Render free web service sleeps after 15 minutes without traffic and takes about a minute to wake. Free instance hours
(750 per month) are shared by all free services in a workspace
([Render documentation](https://render.com/docs/free)).

An uptime monitor such as UptimeRobot can keep it awake and report problems: add a **keyword** monitor on
`/healthz`, every 5 minutes, that alerts when the text `"live_available":true` is missing. It calls no model.

The app cannot read your credit balances. Check the Nebius and Tavily dashboards regularly during judging.
