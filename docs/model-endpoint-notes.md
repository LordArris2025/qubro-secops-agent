# Nebius Token Factory: verification notes

Fill this in on Day 1/2, after the Builder Program credits arrive. Nothing below is verified yet.

| Item | Value | Verified how / when |
|---|---|---|
| Base URL | _copy from Token Factory docs_ | |
| Exact model id for NVIDIA Nemotron 3.5 Super VL | _copy from the catalogue_ | |
| Endpoint style (OpenAI-compatible chat completions?) | _unconfirmed_ | |
| Image input format (data URL vs URL) | _unconfirmed_ | |
| JSON / structured-output mode available? | _unconfirmed_ | |
| Max image size / count per request | _unconfirmed_ | |
| Rate limits | _unconfirmed_ | |

Day 2 vision smoke test (go/no-go for the overlay feature):

1. Run 5 fixtures live with `REPLAY_MODE=false`.
2. Record, per fixture: schema-valid JSON on first try? repair needed? box IoU vs `truth.json`?
3. Decide: overlay leads the demo, or fall back to tiled screenshots, or IOC list only.
4. Write the verdict and the chosen fallback here. **This is a recorded go/no-go decision, not a pass/fail threshold**: there is no minimum overlay hit rate for the Day 2 exit. The 0.70 `overlay_hit_rate` is a Day 6 goal measured after any tiling.

Tiling of large screenshots is **not implemented yet**; build it only if the smoke test says it is needed.

`app/clients/nebius.py` assumes the OpenAI-compatible `/chat/completions` shape with an `image_url` data URL.
Change it here and in the client if the real API differs.
