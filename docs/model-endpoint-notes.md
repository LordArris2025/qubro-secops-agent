# Nebius Token Factory: verification notes

Nothing below is confirmed by a live call yet. Entries marked "docs" were read from Nebius pages on 22 Dec 2026.

| Item | Value | Verified how / when |
|---|---|---|
| Base URL | `https://api.tokenfactory.nebius.com/v1/` | docs (vision-capabilities page) |
| Exact model id for NVIDIA Nemotron 3.5 Super VL | `nvidia/Nemotron-3.5-Super-VL` | docs (Nemotron models page); confirm in the catalogue |
| Endpoint style (OpenAI-compatible chat completions?) | `/chat/completions`, Bearer token | docs |
| Image input format (data URL vs URL) | `image_url` part; docs say URL or base64, example shows URL only | data URL form unconfirmed |
| JSON / structured-output mode available? | _unconfirmed_ | |
| Max image size / count per request | _unconfirmed_ | |
| Rate limits | _unconfirmed_ | |

Day 2 vision smoke test (go/no-go for the overlay feature):

1. Run 5 fixtures live with `REPLAY_MODE=false`.
2. Record, per fixture: schema-valid JSON on first try? repair needed? box IoU vs `truth.json`?
3. Decide: overlay leads the demo, or fall back to tiled screenshots, or IOC list only.
4. Write the verdict and the chosen fallback here. **This is a recorded go/no-go decision, not a pass/fail threshold**: there is no minimum overlay hit rate for the Day 2 exit. The 0.70 `overlay_hit_rate` is a Day 6 goal measured after any tiling.

Tiling of large screenshots is implemented (`app/core/tiling.py`, settings `TILE_*`) but **untested against the real model**. Fixture `f17-large-wall-display` (3000x1120) exercises it. Check on Day 2 whether the overview alone is enough; keep `TILE_MAX` low to cap cost.

`app/clients/nebius.py` assumes the OpenAI-compatible `/chat/completions` shape with an `image_url` data URL.
Change it here and in the client if the real API differs.

See also docs/live-integration-notes.md for Tavily and Composio (what was checked against official docs, and the first live run).
