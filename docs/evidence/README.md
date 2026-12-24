# Live evidence

[`nebius-live-f01.json`](nebius-live-f01.json) is an answer from `nvidia/Nemotron-3.5-Super-VL` on Nebius Token Factory,
saved by `scripts/smoke_nebius.py` on the author's machine (22 Dec 2026) for the synthetic fixture `f01-gateway-beacon`
(one dashboard screenshot and one alert log, redacted locally first).

Read it with these limits:

- One run on one synthetic case. It is **not** an accuracy measurement.
- It was captured with an earlier version of the prompt: `evidence_ref` is empty and `bbox` values are the corner form
  `[x1, y1, x2, y2]` exactly as returned. The current client converts corners to `[x, y, w, h]`.
- `IP_1` is the local redaction token: the public IP never reached the model.
- The `severity` and `blast_radius` in this raw answer are not what the app shows: code recomputes both.
- Claim verdicts are not in the file. They are added later by the deterministic Citation Verifier.

To produce your own: set the three `NEBIUS_*` values in `.env` and run `python scripts/smoke_nebius.py`.
The answer is saved under `data/` (git-ignored).
