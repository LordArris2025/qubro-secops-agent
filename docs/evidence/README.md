# Live evidence

## Toloka human expert review

![Expert review panel in the app: run succeeded, 2 of 2 done, one claim judged correct and one incorrect](toloka-panel.png)

The app's "Expert review" panel on the hosted demo (25 Dec 2026), reading the trial run of 23 Dec 2026 through the
Toloka API: 2 claims, 1 expert, $2.82. The expert judged the Log4Shell claim correct and the invented
`CVE-2099-1002` claim incorrect, with sources. Claims are uploaded and runs started by hand in Toloka.

### The same run in Toloka Platform

![Toloka Platform run overview: completed, 2 of 2 items done, $2.82 spent](toloka-platform-run.png)

![Toloka Platform experts panel: 3 started training or exam, 1 qualified, 1 submitted](toloka-platform-experts.png)

Pipeline "Verify correctness", run on 23 Dec 2026. Three experts started the training or exam, one qualified and
submitted the work. Screenshots are cropped from the author's account.

## Live run on the hosted demo

![Fixture f21 in live mode: Nemotron 3.5 Super VL, boxes on the screenshot, a claim verified from cve.org](live-run-f21.png)

Fixture `f21-log4shell` on [the hosted demo](https://qubro-secops-agent.onrender.com) (25 Dec 2026): answer from
`nvidia/Nemotron-3.5-Super-VL` on Nebius Token Factory, claim verified from a cve.org source retrieved by Tavily.
The screenshot is cropped from the author's browser.

## A saved model answer

[`nebius-live-f01.json`](nebius-live-f01.json) is an answer from `nvidia/Nemotron-3.5-Super-VL` on Nebius Token Factory,
saved by `scripts/smoke_nebius.py` on the author's machine (22 Dec 2026) for the synthetic fixture `f01-gateway-beacon`
(one dashboard screenshot and one alert log, redacted locally first).

Read it with these limits:

- One run on one synthetic case.
- It was captured with an earlier version of the prompt: `evidence_ref` is empty and `bbox` values are the corner form
  `[x1, y1, x2, y2]` exactly as returned. The current client converts corners to `[x, y, w, h]`.
- `IP_1` is the local redaction token: the public IP never reached the model.
- The `severity` and `blast_radius` in this raw answer are not what the app shows: code recomputes both.
- Claim verdicts are not in the file. They are added later by the deterministic Citation Verifier.

To produce your own: set the three `NEBIUS_*` values in `.env` and run `python scripts/smoke_nebius.py`.
The answer is saved under `data/` (git-ignored).
