# Demo script (target under 3 minutes)

Rules: no music, text overlays instead of third-party logos where possible, all data synthetic, narrate how the project uses Nebius Token Factory.

| Time | Scene | Must be visible |
|---|---|---|
| 0:00-0:15 | 3 AM, one analyst, an alert on a camera gateway. Run `f01-gateway-beacon`. | Redaction counts, stage ticker |
| 0:15-0:50 | Vision result | Click an indicator, its box lights up. Topology blast radius (`f02` or `f07`). Say: direct call to Nebius Token Factory |
| 0:50-1:25 | Grounding | Run `f02`: claims about the invented CVE turn red (no source) and stay out of the draft. Then run `f21-log4shell`: claims about a real CVE turn green with a source link. Say what green means: the CVE id and version appear on the same allowlisted page, not that the sentence was fact-checked |
| 1:25-1:50 | Injection | Run `f05-prompt-injection`: flagged, ignored, audit entry |
| 1:50-2:30 | Approval | Diff preview, approve, execute. **Only claim a real GitHub issue if live Composio is wired by then.** Otherwise say dry-run |
| 2:30-2:50 | Benchmark | `bench/metrics.json`, quoting only numbers from recorded live responses |
| 2:50-2:58 | Close | Repo URL and license |

Do not show numbers measured on placeholder data as model accuracy.
